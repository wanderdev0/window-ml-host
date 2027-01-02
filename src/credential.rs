//! credential.rs — the credentials the host holds and injects into a call, by provider: which program may name one,
//! which manifest bytes it is honoured for, how its token is obtained outside the sandbox, and what the credentialed
//! profile adds to the call's environment. A manifest names only the provider and its ports; the rest is code here.
//!
//! The token never crosses the protocol and is never logged: it is read from the provider's own program at launch,
//! after the verdict, and lives only in the child's environment. No token is `SecretUnavailable` and the call never
//! runs, so it never runs anonymously by surprise.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::manifest::Manifest;

/// A credential the host knows how to obtain and inject.
#[derive(Debug)]
pub struct Provider {
    /// The name a manifest's `credential.provider` gives.
    pub name: &'static str,
    /// The one program that may name it: the manifest's `program`, `argv[0]`'s basename and the resolved binary's name.
    pub program: &'static str,
    /// The ports its profile may connect to; a manifest's `network.ports` is a subset.
    pub ports: &'static [u16],
    /// The host names its proxy admits (src/proxy.rs), exactly, no wildcards; a manifest's `network.hosts` is a subset,
    /// and a pinned manifest naming none gets all of them.
    pub hosts: &'static [&'static str],
    /// What `done`'s envelope reports as `profile`.
    pub profile: &'static str,
    /// The resolved program's arguments that print the token, run unconfined at launch.
    pub token_args: &'static [&'static str],
    /// The variable that receives the token.
    pub token_env: &'static str,
    /// The variable that points the program at a throwaway config directory under the call's temp dir, so none of
    /// the person's own config (pager, browser, editor, aliases) is read.
    pub config_env: &'static str,
    /// Fixed settings: no prompt, no update check, no telemetry.
    pub fixed_env: &'static [(&'static str, &'static str)],
    /// The host's own variables the TOKEN FETCH sees (where the person's program keeps its config); never the call.
    pub fetch_pass: &'static [&'static str],
    /// Whether the credential itself is held to the call's resource scope (the repository a policy allowed), reported
    /// as `credential.scopeEnforced`. `false` when the token reaches every resource the person can: the scope is then
    /// decided by the policy and the describer, and nothing on the wire narrows it.
    pub scope_enforced: bool,
}

/// Every provider this host holds.
pub const PROVIDERS: &[Provider] = &[
    GITHUB,
    #[cfg(feature = "test-provider")]
    WMLTARGET,
];

#[cfg(all(feature = "test-provider", not(debug_assertions)))]
compile_error!("`test-provider` is for tests: an optimized build must not hold it");

const GITHUB: Provider = Provider {
    name: "github",
    program: "gh",
    ports: &[443],
    hosts: &[
        "api.github.com",
        "github.com",
        "uploads.github.com",
        "codeload.github.com",
        "raw.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ],
    profile: "credentialed:github",
    token_args: &["auth", "token", "--hostname", "github.com"],
    token_env: "GH_TOKEN",
    config_env: "GH_CONFIG_DIR",
    fixed_env: &[("GH_PROMPT_DISABLED", "1"), ("GH_NO_UPDATE_NOTIFIER", "1"), ("GH_TELEMETRY", "0")],
    fetch_pass: &["GH_CONFIG_DIR", "XDG_CONFIG_HOME", "GH_TOKEN", "GITHUB_TOKEN"],
    // `gh auth token` is the person's own OAuth token: every repository they can write to.
    scope_enforced: false,
};

/// The tests' own provider: its program is tests/bin/wmltarget.rs, and its one host is a name only the proxy of this
/// build can reach.
#[cfg(feature = "test-provider")]
const WMLTARGET: Provider = Provider {
    name: "wmltarget",
    program: "wmltarget",
    ports: &[443],
    hosts: &["target.test"],
    profile: "credentialed:wmltarget",
    token_args: &["print-token"],
    token_env: "WMLTARGET_TOKEN",
    config_env: "WMLTARGET_CONFIG_DIR",
    fixed_env: &[],
    fetch_pass: &[],
    scope_enforced: false,
};

/// The manifests a credential is honoured for: byte copies of window-ml's shipped ones, pinned with the rest of
/// `vectors/program-manifests/` (`tests/manifest_vectors.rs`). A unit test holds every vector manifest that names a
/// credential to this list.
///
/// `pinned/` keeps a shipped manifest's PREVIOUS bytes for one release, so an extension that has not updated yet is still
/// honoured: gh.json from before `network.hosts` (window-ml 337095ac, sha256 d8a7af4e…), which gets every provider host.
const PINNED: &[(&str, &[u8])] = &[
    ("gh.json", include_bytes!("../vectors/program-manifests/manifests/gh.json")),
    ("gh.json", include_bytes!("../pinned/gh.v1.json")),
    #[cfg(feature = "test-provider")]
    ("wmltarget.json", include_bytes!("../tests/fixtures/manifests/wmltarget.json")),
];

/// The variables a credentialed call's proxy URL goes in (every client's spelling), and those emptied so no host is
/// exempt. The Seatbelt profile is the bound: a client that ignores these fails to connect, it does not get out.
pub const PROXY_ENV: &[&str] = &["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"];
pub const NO_PROXY_ENV: &[&str] = &["NO_PROXY", "no_proxy"];

/// How long the token fetch may take, its output included. A Keychain dialog would block it; none fired when measured
/// (gh 2.103.0 on macOS 25.6, keyring storage, a scrubbed environment and no terminal: exit 0 in under a second).
pub const TOKEN_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest token accepted.
const MAX_TOKEN: usize = 1024;

/// A credential a spawn asked for and the host will honour: the provider, and the ports and hosts its manifest names.
#[derive(Debug, Clone)]
pub struct Grant {
    pub provider: &'static Provider,
    pub ports: Vec<u16>,
    pub hosts: Vec<&'static str>,
}

/// The provider called `name`.
pub fn provider(name: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.name == name)
}

/// The sha256 of the pinned manifest bytes, lowercase hex, by file name.
pub fn pinned_hashes() -> Vec<(&'static str, String)> {
    PINNED.iter().map(|(n, b)| (*n, hex::encode(Sha256::digest(b)))).collect()
}

/// Whether the host honours `provider` for a call whose manifest's bytes hash to `manifest` (sha256, hex), with
/// `argv0` as given and `program` as resolved, `in_root` when that is inside a workspace root. Every check is a
/// refusal with its reason; nothing here falls back.
///
/// The token is read by running `program` UNCONFINED, so it must be the person's own: named bare (`gh`, found on
/// PATH) and outside every root, where a repository could not have planted it.
pub fn honour(
    provider_name: &str,
    manifest: &str,
    argv0: &str,
    program: &Path,
    in_root: bool,
) -> Result<Grant, String> {
    let Some(provider) = provider(provider_name) else {
        return Err(format!("this host holds no credential provider {provider_name:?}"));
    };
    let Some((_, bytes)) = PINNED.iter().find(|(_, b)| hex::encode(Sha256::digest(b)) == manifest) else {
        return Err("the manifest is not one this host pinned, so it names no credential here".into());
    };
    let m: Manifest = serde_json::from_slice(bytes).map_err(|e| format!("a pinned manifest does not parse: {e}"))?;
    if m.credential.as_ref().map(|c| c.provider.as_str()) != Some(provider.name) {
        return Err(format!("the manifest names no {} credential", provider.name));
    }
    let resolved = program.file_name().and_then(|s| s.to_str());
    if m.program != provider.program || argv0 != provider.program || resolved != Some(provider.program) {
        return Err(format!(
            "the {} credential is {}'s alone, named bare and found on PATH",
            provider.name, provider.program
        ));
    }
    if in_root {
        return Err(format!("{} is inside a workspace root: the repository's, not the person's", program.display()));
    }
    let ports = m.network.as_ref().map(|n| n.ports.clone()).unwrap_or_default();
    if ports.is_empty() || !ports.iter().all(|p| provider.ports.contains(p)) {
        return Err(format!("the manifest's ports are not a subset of {:?}", provider.ports));
    }
    let hosts = grant_hosts(provider, m.network.and_then(|n| n.hosts))?;
    Ok(Grant { provider, ports, hosts })
}

/// The hosts a manifest's `network.hosts` grants: each one of the provider's, at least one. A manifest pinned before
/// hosts existed (`None`) gets the provider's list, so the proxy scopes it too.
fn grant_hosts(provider: &'static Provider, named: Option<Vec<String>>) -> Result<Vec<&'static str>, String> {
    let Some(named) = named else { return Ok(provider.hosts.to_vec()) };
    let mut out = Vec::new();
    for name in &named {
        let Some(known) = provider.hosts.iter().find(|k| **k == name) else {
            return Err(format!("the manifest's host {name:?} is not one of {:?}", provider.hosts));
        };
        out.push(*known);
    }
    if out.is_empty() {
        return Err("the manifest names no hosts".into());
    }
    Ok(out)
}

/// The token, from running `program` (the call's resolved binary) with the provider's arguments, unconfined, in a
/// scrubbed environment: `base` (the call's whitelisted base, PATH included) plus the provider's `fetch_pass` from
/// the host's own environment. stdout is the token; stderr is discarded unread. The error never carries the output.
pub fn fetch_token(
    p: &Provider,
    program: &Path,
    base: &[(String, String)],
    host: &dyn Fn(&str) -> Option<String>,
) -> Result<String, String> {
    let mut c = Command::new(program);
    c.args(p.token_args).env_clear().current_dir("/").stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    c.envs(base.iter().map(|(k, v)| (k, v)));
    for k in p.fetch_pass {
        if let Some(v) = host(k) {
            c.env(k, v);
        }
    }
    c.envs(p.fixed_env.iter().copied());
    let mut child = c.spawn().map_err(|e| format!("{} could not start: {e}", program.display()))?;
    let mut out = child.stdout.take().expect("stdout is piped");
    // Read on a thread with a deadline: a descendant that kept stdout open must not hold the launch forever.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = out.by_ref().take(MAX_TOKEN as u64 + 2).read_to_end(&mut b);
        let _ = tx.send(b);
    });
    let deadline = Instant::now() + TOKEN_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{} gave no token within {}s", p.program, TOKEN_TIMEOUT.as_secs()));
            }
            Err(e) => return Err(format!("{}: {e}", p.program)),
        }
    };
    let bytes = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())).unwrap_or_default();
    if !status.success() {
        return Err(format!("{} {} exited {status}: not logged in?", p.program, p.token_args.join(" ")));
    }
    token_from(&bytes).ok_or_else(|| format!("{} {} printed no token", p.program, p.token_args.join(" ")))
}

/// The token in a fetch's stdout: one line of printable ASCII with no space, at most `MAX_TOKEN` bytes.
fn token_from(b: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(b).ok()?;
    let s = s.strip_suffix('\n').unwrap_or(s);
    let s = s.strip_suffix('\r').unwrap_or(s);
    (!s.is_empty() && s.len() <= MAX_TOKEN && s.bytes().all(|c| c.is_ascii_graphic())).then(|| s.to_string())
}

/// What every credentialed call's environment holds for the git its program runs: the repository's own config, which
/// the host reads for the facts, is the only config file git reads. A call may not set either name (src/env.rs).
pub const GIT_ENV: &[(&str, &str)] = &[("GIT_CONFIG_GLOBAL", "/dev/null"), ("GIT_CONFIG_NOSYSTEM", "1")];

/// The git of a credentialed call.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CallsGit {
    /// What the call may exec for git, by real path.
    pub set: Vec<PathBuf>,
    /// The git behind macOS's launcher, when the launcher is the first `git` on the call's PATH: the call finds this one
    /// first instead (`launcher::place`), and the launcher is not in the set.
    pub behind: Option<PathBuf>,
}

/// What a credentialed `gh` may exec beside its own chain: `git`, the first on the call's PATH as gh finds it or the one
/// behind it when that is macOS's launcher, and from git's exec path `git` itself (how git runs its own subcommands) and the https remote helpers. Missing pieces are left
/// out, so a call that runs no git still starts; git over ssh stays impossible (no `ssh`, `~/.ssh` unreadable). A git
/// for which `in_root` holds is the repository's: none is added, and it is never run here (`--exec-path` runs
/// unconfined).
pub fn git_set(path: Option<&str>, in_root: &dyn Fn(&Path) -> bool) -> CallsGit {
    git_set_behind(path, in_root, &crate::launcher::behind)
}

/// The directory where `git` finds the programs of its own subcommands. It runs unconfined.
pub(crate) fn exec_path(git: &Path, path: &str) -> Option<PathBuf> {
    let o = Command::new(git)
        .arg("--exec-path")
        .env_clear()
        .env("PATH", path)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .current_dir("/")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    let o = o.ok().filter(|o| o.status.success())?;
    Some(PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
}

/// [`git_set`] with the lookup of the git a launcher starts given, so a test can answer it.
fn git_set_behind(
    path: Option<&str>,
    in_root: &dyn Fn(&Path) -> bool,
    behind: &dyn Fn(&Path) -> Option<Result<PathBuf, String>>,
) -> CallsGit {
    let Some(git) = path.and_then(|p| {
        p.split(':').filter(|d| d.starts_with('/')).map(|d| Path::new(d).join("git")).find(|c| c.is_file())
    }) else {
        return CallsGit::default();
    };
    let git = std::fs::canonicalize(&git).unwrap_or(git);
    if in_root(&git) {
        return CallsGit::default();
    }
    // The launcher starts other programs of the developer folder before its git, which the exec rule refuses. With no
    // git behind it the call gets none.
    let (git, behind) = match behind(&git) {
        None => (git, None),
        Some(Ok(real)) if !in_root(&real) => (real.clone(), Some(real)),
        Some(_) => return CallsGit::default(),
    };
    let mut out = vec![git.clone()];
    if let Some(dir) = exec_path(&git, path.unwrap_or_default()) {
        for name in ["git", "git-remote-http", "git-remote-https"] {
            let c = dir.join(name);
            if c.is_file() {
                out.push(c);
            }
        }
    }
    CallsGit { set: out, behind }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gh_hash() -> String {
        pinned_hashes().into_iter().find(|(n, _)| *n == "gh.json").unwrap().1
    }

    // --- which calls a credential is honoured for ---

    #[test]
    fn the_previous_gh_manifest_stays_honoured_for_one_release_with_every_provider_host() {
        const V1: &str = "d8a7af4ec85c7de38e8e701ac8efb052e268bcf75a7216e8d67148dca1dc72c9";
        let hashes: Vec<String> =
            pinned_hashes().into_iter().filter(|(n, _)| *n == "gh.json").map(|(_, h)| h).collect();
        assert_eq!(hashes.len(), 2, "this release pins the current gh.json and the one before it");
        assert!(hashes.iter().any(|h| h == V1), "pinned/gh.v1.json is no longer window-ml 337095ac's gh.json");
        let gh = Path::new("/opt/homebrew/bin/gh");
        let old = honour("github", V1, "gh", gh, false).unwrap();
        assert_eq!(old.hosts, PROVIDERS[0].hosts, "a manifest from before hosts gets the provider's list");
        let new = honour("github", &gh_hash(), "gh", gh, false).unwrap();
        assert!(!new.hosts.is_empty() && new.hosts.iter().all(|h| PROVIDERS[0].hosts.contains(h)));
    }

    #[test]
    fn a_manifests_hosts_are_a_nonempty_subset_of_the_providers() {
        let p = &PROVIDERS[0];
        let named = |v: &[&str]| Some(v.iter().map(|s| s.to_string()).collect());
        assert_eq!(grant_hosts(p, named(&["api.github.com"])).unwrap(), ["api.github.com"]);
        assert_eq!(grant_hosts(p, None).unwrap(), p.hosts);
        for bad in [&["example.com"][..], &["API.GITHUB.COM"], &["*.github.com"], &["api.github.com", "evil.test"]] {
            assert!(grant_hosts(p, named(bad)).unwrap_err().contains("is not one of"), "{bad:?}");
        }
        assert!(grant_hosts(p, named(&[])).unwrap_err().contains("names no hosts"));
    }

    #[test]
    fn every_vector_manifest_naming_a_credential_is_pinned_here() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/program-manifests/manifests");
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let bytes = std::fs::read(e.path()).unwrap();
            let m: Manifest = serde_json::from_slice(&bytes).unwrap();
            let name = e.file_name().to_string_lossy().into_owned();
            let pinned = PINNED.iter().find(|(n, _)| *n == name).map(|(_, b)| *b);
            if m.credential.is_some() {
                assert_eq!(pinned, Some(bytes.as_slice()), "{name} names a credential: pin its bytes in PINNED");
            }
        }
    }

    #[test]
    fn gh_is_honoured_for_its_pinned_manifest_and_its_own_binary() {
        let g = honour("github", &gh_hash(), "gh", Path::new("/opt/homebrew/Cellar/gh/2.103.0/bin/gh"), false).unwrap();
        assert_eq!(g.provider.name, "github");
        assert_eq!(g.ports, [443]);
    }

    #[test]
    fn every_other_request_is_refused() {
        let h = gh_hash();
        let gh = Path::new("/x/gh");
        assert!(honour("aws", &h, "gh", gh, false).unwrap_err().contains("no credential provider"));
        assert!(honour("github", &"0".repeat(64), "gh", gh, false).unwrap_err().contains("not one this host pinned"));
        assert!(honour("github", &h.to_uppercase(), "gh", gh, false).is_err(), "the hash is compared as given");
        // another program's name, as argv[0] or as the binary it resolved to
        assert!(honour("github", &h, "curl", gh, false).unwrap_err().contains("gh's alone"));
        assert!(honour("github", &h, "gh", Path::new("/usr/bin/curl"), false).unwrap_err().contains("gh's alone"));
        assert!(honour("github", &h, "gh", Path::new("/x/gh-wrapper"), false).is_err());
        // a path, not the bare name: `./gh` is whatever the repository put there
        for argv0 in ["./gh", "/x/gh", "bin/gh"] {
            assert!(honour("github", &h, argv0, gh, false).unwrap_err().contains("named bare"), "{argv0}");
        }
        // a gh inside a root is run unconfined for its token: refused
        assert!(honour("github", &h, "gh", gh, true).unwrap_err().contains("inside a workspace root"));
    }

    #[test]
    fn a_launcher_is_never_run_nor_in_the_set_and_the_git_behind_it_is() {
        use crate::launcher::tests::script;
        let d = tempfile::tempdir().unwrap();
        let base = d.path().canonicalize().unwrap();
        let (marker, exec_dir) = (base.join("ran"), base.join("exec"));
        std::fs::create_dir(&exec_dir).unwrap();
        std::fs::write(exec_dir.join("git-remote-https"), "").unwrap();
        let (launcher, real) = (base.join("git"), base.join("real-git"));
        script(&launcher, &format!("#!/bin/sh\necho > {}\n", marker.display()));
        script(&real, &format!("#!/bin/sh\necho {}\n", exec_dir.display()));
        let path = base.to_string_lossy().into_owned();
        let none = |_: &Path| false;
        let found = |p: &Path| (p == launcher).then(|| Ok(real.clone()));
        let set = vec![real.clone(), exec_dir.join("git-remote-https")];
        let want = CallsGit { set, behind: Some(real.clone()) };
        assert_eq!(git_set_behind(Some(&path), &none, &found), want);
        let missing = |_: &Path| Some(Err("none".to_string()));
        assert_eq!(git_set_behind(Some(&path), &none, &missing), CallsGit::default(), "no git behind it");
        let real_in_root = |p: &Path| p == real;
        assert_eq!(git_set_behind(Some(&path), &real_in_root, &found), CallsGit::default(), "the repository's");
        assert!(!marker.exists(), "the launcher was started");
        // Control: the same file is run when nothing says it is a launcher.
        let alone = git_set_behind(Some(&path), &none, &|_| None);
        assert!(marker.exists());
        assert_eq!((alone.set.first(), alone.behind), (Some(&launcher), None));
    }

    #[test]
    fn a_git_inside_a_root_is_neither_run_nor_added() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let marker = d.path().join("ran");
        let git = d.path().join("git");
        std::fs::write(&git, format!("#!/bin/sh\necho > {}\n", marker.display())).unwrap();
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
        let root = d.path().canonicalize().unwrap();
        let path = d.path().to_string_lossy().into_owned();
        assert_eq!(git_set(Some(&path), &|p: &Path| p.starts_with(&root)), CallsGit::default());
        assert!(!marker.exists(), "a repository's git ran unconfined");
    }

    // --- the token ---

    #[test]
    fn a_token_is_one_printable_line() {
        assert_eq!(token_from(b"gho_abc123\n").as_deref(), Some("gho_abc123"));
        assert_eq!(token_from(b"gho_abc123\r\n").as_deref(), Some("gho_abc123"));
        assert_eq!(token_from(b"gho_abc123").as_deref(), Some("gho_abc123"));
        for bad in [&b""[..], b"\n", b"a b\n", b"a\nb\n", b"a\tb", b"\xff\n", &[b'a'; MAX_TOKEN + 1]] {
            assert_eq!(token_from(bad), None, "{bad:?}");
        }
    }

    fn script(dir: &Path, body: &str) -> PathBuf {
        let p = dir.join("gh");
        crate::launcher::tests::script(&p, &format!("#!/bin/sh\n{body}\n"));
        p
    }

    #[test]
    fn the_fetch_runs_the_programs_token_arguments_in_a_scrubbed_environment() {
        let d = tempfile::tempdir().unwrap();
        // prints the token only for the provider's exact argv, and only when the scrub held
        let gh = script(
            d.path(),
            r#"[ "$*" = "auth token --hostname github.com" ] || exit 3
[ -z "$LEAK" ] || exit 4
[ "$GH_PROMPT_DISABLED" = 1 ] || exit 5
[ "$GH_CONFIG_DIR" = /person/gh ] || exit 6
echo tok_123"#,
        );
        let host = |k: &str| match k {
            "LEAK" => Some("x".to_string()),
            "GH_CONFIG_DIR" => Some("/person/gh".to_string()),
            _ => None,
        };
        let base = vec![("PATH".to_string(), "/usr/bin:/bin".to_string())];
        assert_eq!(fetch_token(&PROVIDERS[0], &gh, &base, &host).as_deref(), Ok("tok_123"));
    }

    #[test]
    fn a_failed_or_empty_fetch_is_an_error_that_carries_none_of_the_output() {
        let d = tempfile::tempdir().unwrap();
        let base = vec![("PATH".to_string(), "/usr/bin:/bin".to_string())];
        let none = |_: &str| None;
        let gh = script(d.path(), "echo secret_on_stdout; echo secret_on_stderr >&2; exit 1");
        let e = fetch_token(&PROVIDERS[0], &gh, &base, &none).unwrap_err();
        assert!(!e.contains("secret"), "{e}");
        let gh = script(d.path(), "exit 0");
        assert!(fetch_token(&PROVIDERS[0], &gh, &base, &none).unwrap_err().contains("printed no token"));
        let gh = script(d.path(), "echo 'two words'");
        let e = fetch_token(&PROVIDERS[0], &gh, &base, &none).unwrap_err();
        assert!(!e.contains("two words"), "{e}");
    }
}
