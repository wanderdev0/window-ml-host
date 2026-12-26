//! gitconfig.rs — whether a repository's OWN config makes git run a program: the host reads the repository-level config
//! (and what its `include`/`includeIf` pull in) for the keys that do, and reports `repoConfigRunsCode` with the reasons.
//!
//! Repository config arrived with the repository and is untrusted; the person's global config is theirs and is not read
//! here. A git "read" is only a read when this is false (ruling of 2026-10-15, window-ml's SHELL.md). The host also pins
//! `core.fsmonitor` and `core.pager` for every spawn (`env.rs`), so this fact is the second line, not the only one.

use std::path::{Path, PathBuf};

/// The most bytes read from one config file, and the deepest include chain followed.
const MAX_CONFIG_BYTES: u64 = 1 << 20;
const MAX_INCLUDE_DEPTH: usize = 10;
/// How many config files one repository's includes may make the host read, a diamond's shared file counted each time.
const MAX_INCLUDE_READS: usize = 64;

/// What the host found about the repository a call runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoConfig {
    /// The work tree (the directory holding `.git`).
    pub root: PathBuf,
    pub runs_code: bool,
    /// Each key or include that makes it so, as a sentence naming the key: never a value, which came with the
    /// repository.
    pub reasons: Vec<String>,
    /// The repository's own git directory (a linked worktree's, for one), resolved: what the host's own git queries
    /// name as `GIT_DIR` (src/gitfacts.rs). `None` when it could not be found, which makes `runs_code` true.
    pub git_dir: Option<PathBuf>,
    /// The common git directory, resolved: a linked worktree's `commondir`, else the git directory itself. Where git
    /// reads `info/exclude` from. `None` when it could not be found.
    pub common_dir: Option<PathBuf>,
    /// The repository's remotes as the host parsed them ([`remotes`]), or why none are reported. Never a URL.
    pub remotes: Result<Vec<Remote>, String>,
}

/// One remote of the repository a call runs in, as the host parsed its URL: the host name lowercased and the
/// canonical `owner/repo` (window-ml's PROGRAM_MANIFEST.md, "Resources"). The URL itself never leaves the host: it can
/// carry a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Remote {
    pub name: String,
    pub host: String,
    pub target: String,
}

/// Why a call that starts under a repository's own `modules` or `worktrees` runs code: `safe.bareRepository` leaves git
/// free to use a repository kept there, and the facts describe the one around it.
const INSIDE_GIT_DIR: &str =
    "the call starts inside .git/modules or .git/worktrees, where git may use another repository's config";

/// Whether `dir`, resolved, is `modules` or `worktrees` in a `.git`, or lies below one, anywhere in its path: git's own
/// test, whatever repository is nearest. The names are compared as the file system does: in any case on macOS.
pub(crate) fn in_kept_repositories(dir: &Path) -> bool {
    let dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
    let parts: Vec<_> = dir.components().map(|c| c.as_os_str().to_string_lossy()).collect();
    let same = |a: &str, b: &str| if cfg!(target_os = "macos") { a.eq_ignore_ascii_case(b) } else { a == b };
    parts.windows(2).any(|w| same(&w[0], ".git") && (same(&w[1], "modules") || same(&w[1], "worktrees")))
}

/// The path a gitfile or a `commondir` file holds, as git reads it: the line ends come off and nothing else, so a name
/// with a space at either end is that name.
pub(crate) fn named_path(s: &str) -> &str {
    s.trim_end_matches(['\n', '\r'])
}

/// The text of a gitfile or a `commondir` file. Nothing but a regular file of at most [`MAX_CONFIG_BYTES`] is opened.
pub(crate) fn read_path_file(p: &Path) -> std::io::Result<String> {
    match std::fs::metadata(p)? {
        m if !m.is_file() => Err(std::io::Error::other("it is not a regular file")),
        m if m.len() > MAX_CONFIG_BYTES => Err(std::io::Error::other("it is larger than the host reads")),
        _ => std::fs::read_to_string(p),
    }
}

/// The path the gitfile `dotgit` names, as written there; `None` when it is not a gitfile the host reads.
pub(crate) fn gitfile_path(dotgit: &Path) -> Option<PathBuf> {
    let text = read_path_file(dotgit).ok()?;
    let named = text.strip_prefix("gitdir:")?;
    Some(PathBuf::from(named_path(named.strip_prefix(' ').unwrap_or(named))))
}

/// The directory the `commondir` file of `gitdir` names, resolved: where git reads the config, the hooks and the branches
/// of a linked worktree. `None` when there is no such file, or it names nothing that exists.
pub(crate) fn common_dir(gitdir: &Path) -> Option<PathBuf> {
    let text = read_path_file(&gitdir.join("commondir")).ok()?;
    gitdir.join(named_path(&text)).canonicalize().ok().filter(|d| d.is_dir())
}

/// Why the nearest `.git` answers for nothing when [`is_seen_repository`] did not see a repository in it.
const NOT_SEEN: &str = "the host could not see a repository in the nearest .git, so git may use another one's config";

/// Whether the host has seen what git asks of a repository: a `HEAD` in `gitdir` that is a ref or an object id, and in
/// `common` the directories `objects` and `refs`, each open to a search. Anything it could not look at is not seen.
pub(crate) fn is_seen_repository(gitdir: &Path, common: &Path) -> bool {
    // `x/.` resolves only where `x` is a directory this user may search, which is what git needs of the two.
    let dir = |n: &str| std::fs::metadata(common.join(n).join(".")).is_ok_and(|m| m.is_dir());
    reads_as_head(&gitdir.join("HEAD")) && dir("objects") && dir("refs")
}

/// Whether the file `head` starts as git's `HEAD` does: `ref:` and a name under `refs/`, or a whole object id. A
/// symlink is not read, and nothing but a regular file is opened.
fn reads_as_head(head: &Path) -> bool {
    use std::io::Read;
    if !std::fs::symlink_metadata(head).is_ok_and(|m| m.is_file()) {
        return false;
    }
    let mut start = Vec::new();
    // Git reads as much, so a name past it is not one to git either.
    if !std::fs::File::open(head).is_ok_and(|f| f.take(255).read_to_end(&mut start).is_ok()) {
        return false;
    }
    if let Some(name) = start.strip_prefix(b"ref:") {
        // The blanks git skips here, a form feed not among them.
        let blanks = name.iter().take_while(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r')).count();
        return name[blanks..].starts_with(b"refs/");
    }
    let id = start.trim_ascii_end();
    matches!(id.len(), 40 | 64) && id.iter().all(u8::is_ascii_hexdigit)
}

/// What the repository's own config says of its index: the length of an object id in bytes, and the work tree the names
/// in it are of when it is not the folder of the `.git`. The keys are git's (`extensions.objectFormat`,
/// `extensions.worktreeConfig`, `core.worktree`), read where git reads them; an include is not followed. `None` when a
/// config cannot be read, or one of the last two has a value that is none to git or to the host.
pub(crate) fn index_facts(gitdir: &Path, common: &Path) -> Option<(usize, Option<PathBuf>)> {
    let read = |f: PathBuf| match f.try_exists() {
        Ok(false) => Some(vec![]),
        Ok(true) => read_config(&f, "").ok(),
        Err(_) => None,
    };
    let last = |of: &[Entry], section: &str, key: &str| {
        let is = |e: &&Entry| e.section == section && e.subsection.is_none() && e.key == key;
        of.iter().rfind(is).map(|e| e.value.clone())
    };
    let shared = read(common.join("config"))?;
    let hash = match last(&shared, "extensions", "objectformat") {
        Some(Some(v)) if v == "sha256" => 32,
        _ => 20,
    };
    let per_worktree = match last(&shared, "extensions", "worktreeconfig") {
        None => false,
        Some(v) => git_bool(v.as_deref())?,
    };
    let own = if per_worktree { read(gitdir.join("config.worktree"))? } else { vec![] };
    // Without the extension, git leaves the shared `core.worktree` to the main work tree. A repository with a
    // `commondir` file is another one, whatever the file names.
    let is_shared = per_worktree || gitdir.join("commondir").symlink_metadata().is_err();
    let work = last(&own, "core", "worktree").or(last(&shared, "core", "worktree").filter(|_| is_shared));
    match work {
        None => Some((hash, None)),
        Some(w) => Some((hash, Some(gitdir.join(w.filter(|w| !w.is_empty())?)))),
    }
}

/// The boolean git reads from a value: `None` (a bare key) is true and an empty one false. `None` for a value that is
/// none, and for a number in a form the host does not read (`0x0`, `0k`).
fn git_bool(value: Option<&str>) -> Option<bool> {
    let Some(v) = value else { return Some(true) };
    match v.to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Some(true),
        "" | "false" | "no" | "off" => Some(false),
        n => git_int(n).map(|n| n != 0),
    }
}

/// Finds the repository containing `dir` (walking up to the first `.git`) and inspects its config. `None` when `dir`
/// is in no repository, which the caller reports as runs-no-code: so only a `.git` that is certainly absent (NotFound)
/// is passed over, and one that cannot be read is a repository whose config runs code. So is one the host did not see
/// a repository in: git may pass over it and use one further up, which the host does not go looking for.
pub fn inspect(dir: &Path) -> Option<RepoConfig> {
    let (root, dotgit, md) = dir.ancestors().find_map(|a| {
        let p = a.join(".git");
        match std::fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            md => Some((a.to_path_buf(), p, md)),
        }
    })?;
    let mut r = RepoConfig {
        root: root.clone(),
        runs_code: false,
        reasons: vec![],
        git_dir: None,
        common_dir: None,
        remotes: Err("the repository's config could not be read".into()),
    };
    let mut flag = |why: String| {
        r.runs_code = true;
        r.reasons.push(why);
    };
    if in_kept_repositories(dir) {
        flag(INSIDE_GIT_DIR.into());
    }
    let md = match md {
        Ok(md) => md,
        Err(e) => {
            flag(format!("{} cannot be read: {e}", dotgit.display()));
            return Some(r);
        }
    };
    let gitdir = if md.file_type().is_symlink() {
        flag(".git is a symlink, so its config is wherever it points".into());
        return Some(r);
    } else if md.is_dir() {
        dotgit.clone()
    } else if !md.is_file() {
        flag(NOT_SEEN.into());
        r.remotes = Err(NOT_SEEN.into());
        return Some(r);
    } else {
        // A gitfile (`gitdir: <path>`): a worktree or a submodule.
        match gitfile_path(&dotgit) {
            Some(p) => {
                let p = if p.is_absolute() { p } else { root.join(p) };
                match p.canonicalize() {
                    Ok(c) => c,
                    Err(_) => {
                        flag(format!(".git points at {}, which does not resolve", shown_path(&p)));
                        return Some(r);
                    }
                }
            }
            None => {
                flag(".git is a file that is not a gitfile".into());
                return Some(r);
            }
        }
    };
    // A linked worktree keeps its shared config in the common dir, and may have its own config.worktree.
    // Only a `commondir` that is NotFound (a main worktree) falls back to the gitdir; one that cannot be read or does
    // not resolve would skip the shared config and report false, so it is runs-code with the reason.
    let common = match read_path_file(&gitdir.join("commondir")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => gitdir.clone(),
        Err(e) => {
            flag(format!("{} cannot be read: {e}", gitdir.join("commondir").display()));
            flag(NOT_SEEN.into());
            r.remotes = Err(NOT_SEEN.into());
            return Some(r);
        }
        Ok(c) => {
            let c = PathBuf::from(named_path(&c));
            let c = if c.is_absolute() { c } else { gitdir.join(c) };
            match c.canonicalize() {
                Ok(c) => c,
                Err(_) => {
                    flag(format!("commondir points at {}, which does not resolve", shown_path(&c)));
                    return Some(r);
                }
            }
        }
    };
    let git_dir = gitdir.canonicalize().ok();
    let trusted: Vec<PathBuf> = [root.canonicalize().ok(), gitdir.canonicalize().ok(), common.canonicalize().ok()]
        .into_iter()
        .flatten()
        .collect();
    let (mut chain, mut reads) = (Vec::new(), 0usize);
    for f in [common.join("config"), gitdir.join("config.worktree")] {
        if f.exists() {
            scan_file(&f, &trusted, &mut chain, &mut reads, &mut flag);
        }
    }
    if !is_seen_repository(&gitdir, &common) {
        flag(NOT_SEEN.into());
        r.remotes = Err(NOT_SEEN.into());
        return Some(r);
    }
    r.git_dir = git_dir;
    r.common_dir = common.canonicalize().ok();
    r.remotes = remotes(&[common.join("config"), gitdir.join("config.worktree")]);
    Some(r)
}

/// The longest remote URL the host parses; a longer one makes the fact `null`.
const MAX_URL: usize = 2048;

/// The remotes the repository's own config files name, each parsed by [`canonical_remote`], or why there are none to
/// report. A config whose remote URLs could mean something other than they say is `Err`: an include (followed or
/// not), a `url.<base>.insteadOf` or `pushInsteadOf`, a `remote.<n>.pushurl`, a `remote.<n>.gh-resolved` that is not
/// exactly `base` or is given more than once, a remote with no URL or more than one, a URL the host does not read, or a
/// remote whose name is not plain characters (`is_plain`). Each reason names the remote and the cause, never the URL
/// or any part of it.
pub fn remotes(files: &[PathBuf]) -> Result<Vec<Remote>, String> {
    let mut urls: Vec<(String, Vec<String>)> = Vec::new();
    let mut resolved: Vec<String> = Vec::new();
    // Why a file could not be read stays out of the fact: `reasons` already says it, for the call to ask on.
    let unread = || "the repository's config could not be read".to_string();
    for f in files {
        if !f.try_exists().map_err(|_| unread())? {
            continue;
        }
        for e in read_config(f, "the repository's config").map_err(|_| unread())? {
            match (e.section.as_str(), e.key.as_str(), &e.subsection) {
                ("include" | "includeif", _, _) => return Err("the repository's config includes another file".into()),
                ("url", "insteadof" | "pushinsteadof", _) => {
                    return Err("the repository's config rewrites remote URLs (url.*.insteadOf)".into());
                }
                ("remote", "pushurl", Some(n)) => return Err(format!("remote {} has a push URL", shown_name(n))),
                ("remote", key, Some(n)) if key != "url" => {
                    if key == "gh-resolved" {
                        if e.value.as_deref() != Some("base") {
                            return Err(format!("remote {} has a gh-resolved value other than base", shown_name(n)));
                        }
                        if resolved.contains(n) {
                            return Err(format!("remote {} has more than one gh-resolved value", shown_name(n)));
                        }
                        resolved.push(n.clone());
                    }
                    if !urls.iter().any(|(m, _)| m == n) {
                        urls.push((n.clone(), vec![]));
                    }
                }
                ("remote", "url", Some(n)) => {
                    let v = e.value.clone().unwrap_or_default();
                    match urls.iter_mut().find(|(m, _)| m == n) {
                        Some((_, list)) => list.push(v),
                        None => urls.push((n.clone(), vec![v])),
                    }
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    for (name, list) in urls {
        if list.is_empty() {
            // git reads a remote with no URL as its name, so a list without it is not the one git would use.
            return Err(format!("remote {} has no URL", shown_name(&name)));
        }
        if list.len() > 1 {
            return Err(format!("remote {} has more than one URL", shown_name(&name)));
        }
        let (host, target) =
            canonical_remote(&list[0]).map_err(|cause| format!("remote {}'s URL {cause}", shown_name(&name)))?;
        if !is_plain(&name) {
            return Err("a remote's name is not plain characters".into());
        }
        out.push(Remote { name, host, target });
    }
    Ok(out)
}

/// A remote's name as a reason may show it: a name of plain characters, else "a remote".
fn shown_name(n: &str) -> String {
    if is_plain(n) { n.to_string() } else { "a remote".into() }
}

/// Parses a remote URL to `(host, owner/repo)`, both lowercased, the repo's trailing `.git` stripped, or the cause it
/// is not read (PROGRAM_MANIFEST.md, "Resources", the canonical target). The forms read: `https://host[:443]/o/r[.git][/]`,
/// `ssh://git@host[:22]/o/r[.git]` and `git@host:o/r[.git]`. Any userinfo other than the plain ssh user `git` is
/// refused, as is a percent-escape, a character outside printable ASCII, another port, and a path that is not exactly
/// two segments. The cause never quotes the URL.
pub fn canonical_remote(url: &str) -> Result<(String, String), &'static str> {
    if url.len() > MAX_URL {
        return Err("is longer than the host reads");
    }
    if !url.chars().all(|c| c.is_ascii_graphic()) || url.contains('%') {
        return Err("is not a form the host reads");
    }
    let (user, hostport, path, default_port) = if let Some(rest) = url.strip_prefix("https://") {
        let (auth, path) = rest.split_once('/').unwrap_or((rest, ""));
        if auth.contains('@') {
            return Err("carries credentials");
        }
        (None, auth, path, "443")
    } else if let Some(rest) = url.strip_prefix("ssh://") {
        let (auth, path) = rest.split_once('/').unwrap_or((rest, ""));
        let Some((user, hp)) = auth.rsplit_once('@') else { return Err("names no ssh user") };
        (Some(user), hp, path, "22")
    } else if !url.contains("://") {
        let Some((auth, path)) = url.split_once(':') else { return Err("is not a form the host reads") };
        if auth.contains('/') || path.starts_with('/') {
            return Err("is not a form the host reads");
        }
        let Some((user, host)) = auth.rsplit_once('@') else { return Err("names no ssh user") };
        (Some(user), host, path, "")
    } else {
        return Err("is not a form the host reads");
    };
    match user {
        Some("git") | None => {}
        Some(u) if u.contains(':') => return Err("carries credentials"),
        Some(_) => return Err("names an ssh user other than git"),
    }
    let host = match hostport.rsplit_once(':') {
        Some((h, p)) if !default_port.is_empty() && p == default_port => h,
        Some(_) => return Err("names a port the host does not read"),
        None => hostport,
    };
    let host = host.to_ascii_lowercase();
    if host.is_empty() || !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        return Err("is not a form the host reads");
    }
    let path = path.to_ascii_lowercase();
    let path = path.strip_suffix('/').unwrap_or(&path);
    let mut segs = path.split('/');
    let (Some(owner), Some(repo), None) = (segs.next(), segs.next(), segs.next()) else {
        return Err("does not name one owner and repository");
    };
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    let owner_ok = (1..=39).contains(&owner.len()) && owner.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    let repo_ok = (1..=100).contains(&repo.len())
        && repo != "."
        && repo != ".."
        && repo.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if !owner_ok || !repo_ok {
        return Err("does not name one owner and repository");
    }
    Ok((host, format!("{owner}/{repo}")))
}

/// The entries of one resolved config file, or why the host reads none: not a regular file, larger than the host
/// reads, not UTF-8, unreadable, or a file git itself refuses. The reason calls the file `at`, never its own path.
fn read_config(real: &Path, at: &str) -> Result<Vec<Entry>, String> {
    let text = match std::fs::metadata(real) {
        // A FIFO or a device would block the read, or never end: it is not opened.
        Ok(m) if !m.is_file() => return Err(format!("{at} is not a regular file")),
        Ok(m) if m.len() > MAX_CONFIG_BYTES => return Err(format!("{at} is larger than the host reads")),
        Ok(_) => match std::fs::read(real).map(String::from_utf8) {
            Ok(Ok(t)) => t,
            // git reads raw bytes; the host reads text, so a file that is not UTF-8 asks rather than read differently.
            Ok(Err(_)) => return Err(format!("{at} is not UTF-8 text the host reads")),
            Err(e) => return Err(format!("{at} could not be read: {e}")),
        },
        Err(e) => return Err(format!("{at}: {e}")),
    };
    // git refuses a file it cannot parse, and so does the host: it reads nothing from it, so it cannot say what the
    // file runs, and the call asks.
    parse(&text).map_err(|u| format!("{at} is not a config git reads (line {})", u.line))
}

/// Reads one config file and the includes it names, flagging what runs code. `chain` is the include path from the
/// repository's own config to this file: a file already on it is a cycle, which git refuses past its depth limit, so it
/// asks. A file reached twice by different paths (a diamond) is read each time, as git does.
fn scan_file(f: &Path, trusted: &[PathBuf], chain: &mut Vec<PathBuf>, reads: &mut usize, flag: &mut dyn FnMut(String)) {
    let Ok(real) = f.canonicalize() else {
        return flag("a config the repository includes does not resolve".into());
    };
    if chain.contains(&real) || chain.len() > MAX_INCLUDE_DEPTH {
        return flag("config includes nest deeper than the host follows".into());
    }
    *reads += 1;
    if *reads > MAX_INCLUDE_READS {
        return flag("config includes read more files than the host follows".into());
    }
    // An include's path is a config value, so a reason names an included file as one and only the repository's own config
    // by its path.
    let at = if chain.is_empty() { real.display().to_string() } else { "a config the repository includes".to_string() };
    let entries = match read_config(&real, &at) {
        Ok(entries) => entries,
        Err(why) => return flag(why),
    };
    let base = real.parent().unwrap_or(Path::new("/")).to_path_buf();
    for e in entries {
        let full = e.shown(false);
        let v = e.value.clone().unwrap_or_default();
        if let Some(why) = runs_code(&e) {
            flag(why);
        }
        let is_include = (e.section == "include" && e.subsection.is_none() && e.key == "path")
            || (e.section == "includeif" && e.subsection.is_some() && e.key == "path");
        if is_include {
            if v.starts_with('~') || v.is_empty() {
                flag(format!("{full}: an include outside the repository"));
                continue;
            }
            let p = if Path::new(&v).is_absolute() { PathBuf::from(&v) } else { base.join(&v) };
            match p.canonicalize() {
                Ok(c) if trusted.iter().any(|t| c.starts_with(t)) => {
                    chain.push(real.clone());
                    scan_file(&c, trusted, chain, reads, flag);
                    chain.pop();
                }
                Ok(_) => flag(format!("{full}: an include outside the repository")),
                // git ignores a missing include; so does the host, since nothing is read from it.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                // Any other failure (a directory it may not search, a file where a directory should be) git refuses.
                Err(e) => flag(format!("{full}: the include could not be resolved: {e}")),
            }
        }
    }
}

/// The most characters of a path from a gitfile or a `commondir` file that a reason shows.
const MAX_SHOWN_PATH: usize = 256;

/// A path a repository's own file names, as a reason may show it: at most [`MAX_SHOWN_PATH`] characters, a cut one
/// ending in `…`, and a control character (a newline) as `?`.
fn shown_path(p: &Path) -> String {
    let text = p.display().to_string();
    let mut out: String = text.chars().take(MAX_SHOWN_PATH).map(|c| if c.is_control() { '?' } else { c }).collect();
    if text.chars().nth(MAX_SHOWN_PATH).is_some() {
        out.push('…');
    }
    out
}

/// Whether a name from a config file is short and of plain characters, so a reason may show it. A URL is not: it has a
/// `:` or an `@`.
pub(crate) fn is_plain(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.chars().all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c))
}

/// When a program key's value is one git runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Runs {
    /// Any value, a bare key included.
    Always,
    /// Unless it is false (`core.fsmonitor`: `true` starts the built-in daemon, a bare key is true).
    UnlessFalse,
    /// Unless it is empty or `cat` (`core.pager`).
    UnlessCat,
    /// Unless it is a boolean, which turns paging on or off (`pager.<cmd>`); any other value is the pager.
    UnlessBool,
    /// Only with a leading `!`, which git hands to the shell.
    Bang,
    /// Only as an absolute path, a program git runs; any other value is a host name.
    AbsolutePath,
    /// Only as `<scheme>::<address>`, or `<scheme>://` with a scheme git has no transport of its own for, which runs
    /// `git remote-<scheme>` (`ext::` runs its command).
    HelperUrl,
}

/// A family of repository config keys whose value git runs as a program, and when it does. A key pattern is
/// `section.key` (no subsection), `section.*.key` (any subsection), `section.?.key` (with or without one) or a literal
/// `section.sub.key`; `*` as the key is any key. Section and key are lower case, as `Entry` holds them.
struct ProgramKeys {
    family: &'static str,
    keys: &'static [&'static str],
    runs: Runs,
}

/// Every repository config key whose value git runs as a program (git 2.56's `git-config(1)`, `git-send-email(1)` and
/// `gitattributes(5)`), and the keys that let a remote URL run a helper. `uploadpack.packObjectsHook` is not here: git
/// reads it only from the person's own config, never the repository's.
const PROGRAM_KEYS: &[ProgramKeys] = &[
    ProgramKeys { family: "fsmonitor", keys: &["core.?.fsmonitor"], runs: Runs::UnlessFalse },
    ProgramKeys { family: "pager", keys: &["core.?.pager"], runs: Runs::UnlessCat },
    // git composes `pager.<cmd>` from the command name, and a name with a dot in it reads as a subsection and a key.
    ProgramKeys { family: "pager", keys: &["pager.?.*"], runs: Runs::UnlessBool },
    ProgramKeys { family: "editor", keys: &["core.editor", "sequence.editor"], runs: Runs::Always },
    ProgramKeys {
        family: "core program",
        keys: &[
            "core.?.hookspath",
            "core.?.sshcommand",
            "core.?.askpass",
            "core.?.gitproxy",
            "core.alternaterefscommand",
        ],
        runs: Runs::Always,
    },
    ProgramKeys {
        family: "diff and merge driver",
        keys: &["diff.external", "diff.*.textconv", "diff.*.command", "merge.*.driver", "interactive.difffilter"],
        runs: Runs::Always,
    },
    ProgramKeys { family: "filter", keys: &["filter.*.*"], runs: Runs::Always },
    ProgramKeys { family: "credential helper", keys: &["credential.?.helper"], runs: Runs::Always },
    // An alias expands to arguments of git's, and which of those run a program is not a set the host can list.
    ProgramKeys { family: "alias", keys: &["alias.*", "alias.*.*"], runs: Runs::Always },
    ProgramKeys { family: "signing", keys: &["gpg.?.program", "gpg.*.defaultkeycommand"], runs: Runs::Always },
    ProgramKeys { family: "hook", keys: &["hook.*.command", "gc.recentobjectshook"], runs: Runs::Always },
    ProgramKeys {
        family: "tool and viewer command",
        keys: &[
            "difftool.*.cmd",
            "difftool.*.path",
            "mergetool.*.cmd",
            "mergetool.*.path",
            "guitool.*.cmd",
            "man.*.cmd",
            "man.*.path",
            "browser.*.cmd",
            "browser.*.path",
        ],
        runs: Runs::Always,
    },
    ProgramKeys {
        family: "remote program",
        keys: &["remote.*.uploadpack", "remote.*.receivepack", "remote.*.vcs"],
        runs: Runs::Always,
    },
    ProgramKeys {
        family: "remote helper",
        keys: &["remote.*.url", "remote.*.pushurl", "submodule.*.url"],
        runs: Runs::HelperUrl,
    },
    ProgramKeys {
        family: "transport enabler",
        keys: &["url.*.insteadof", "url.*.pushinsteadof", "protocol.*.allow", "protocol.allow"],
        runs: Runs::Always,
    },
    ProgramKeys { family: "submodule update", keys: &["submodule.*.update"], runs: Runs::Bang },
    ProgramKeys {
        family: "mail",
        keys: &[
            "sendemail.?.tocmd",
            "sendemail.?.cccmd",
            "sendemail.?.headercmd",
            "sendemail.?.sendmailcmd",
            "imap.tunnel",
        ],
        runs: Runs::Always,
    },
    ProgramKeys { family: "mail", keys: &["sendemail.?.smtpserver"], runs: Runs::AbsolutePath },
    ProgramKeys { family: "trailer", keys: &["trailer.*.cmd", "trailer.*.command"], runs: Runs::Always },
];

/// Whether `pattern` (a `PROGRAM_KEYS` key) names this entry's key.
fn key_matches(pattern: &str, e: &Entry) -> bool {
    let parts: Vec<&str> = pattern.split('.').collect();
    let (section, sub, key) = match parts.as_slice() {
        [s, k] => (*s, None, *k),
        [s, sub, k] => (*s, Some(*sub), *k),
        _ => return false,
    };
    let sub_ok = match (sub, &e.subsection) {
        (None, None) | (Some("?" | "*"), Some(_)) | (Some("?"), None) => true,
        (Some(want), Some(got)) => want == got,
        _ => false,
    };
    section == e.section && sub_ok && (key == "*" || key == e.key)
}

/// Whether git runs this value of a key in a family with these `runs` terms. `None` is a bare key, which git reads as
/// true.
fn value_runs(runs: Runs, value: Option<&str>) -> bool {
    let boolean = |v: &str| matches!(v, "" | "true" | "false" | "yes" | "no" | "on" | "off") || git_int(v).is_some();
    let Some(v) = value else { return matches!(runs, Runs::Always | Runs::UnlessFalse) };
    let lower = v.to_ascii_lowercase();
    match runs {
        Runs::Always => true,
        Runs::UnlessFalse => !matches!(lower.as_str(), "" | "false" | "no" | "off" | "0"),
        Runs::UnlessCat => !matches!(v, "" | "cat"),
        Runs::UnlessBool => !boolean(&lower),
        Runs::Bang => v.trim_start().starts_with('!'),
        Runs::AbsolutePath => v.starts_with('/'),
        Runs::HelperUrl => helper_scheme(v),
    }
}

/// The schemes git reaches a `<scheme>://` URL with on its own, never through `git remote-<scheme>`, compared as
/// written.
const BUILTIN_SCHEMES: &[&str] = &["git", "file", "ssh", "git+ssh", "ssh+git"];

/// The schemes git reaches through curl, compared case insensitively, as curl does.
const CURL_SCHEMES: &[&str] = &["http", "https", "ftp", "ftps"];

/// Whether git hands a URL to `git remote-<scheme>` (transport.c): a run of URL scheme characters (a letter or digit,
/// then letters, digits and `+-.`) followed by `::`, or by `://` when the scheme is neither one of `BUILTIN_SCHEMES` as
/// written nor one of `CURL_SCHEMES` in any case.
fn helper_scheme(url: &str) -> bool {
    let n = url
        .bytes()
        .enumerate()
        .take_while(|&(i, b)| b.is_ascii_alphanumeric() || (i > 0 && b"+-.".contains(&b)))
        .count();
    let rest = &url[n..];
    n > 0
        && (rest.starts_with("::")
            || (rest.starts_with("://")
                && !BUILTIN_SCHEMES.contains(&&url[..n])
                && !CURL_SCHEMES.iter().any(|b| b.eq_ignore_ascii_case(&url[..n]))))
}

/// A plain integer as git's boolean parser reads one: an optional sign, then decimal digits, or octal ones after a
/// leading `0`, inside the 32-bit range. A hexadecimal or unit-suffixed value is `None`, which makes it ask: git reads
/// some of those as booleans too, and asking is the safe side.
fn git_int(v: &str) -> Option<i32> {
    let (neg, digits) = match v.as_bytes().first() {
        Some(b'-') => (true, &v[1..]),
        Some(b'+') => (false, &v[1..]),
        _ => (false, v),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let radix = if digits.len() > 1 && digits.starts_with('0') { 8 } else { 10 };
    let significant = digits.trim_start_matches('0');
    let n = if significant.is_empty() { 0 } else { i64::from_str_radix(significant, radix).ok()? };
    i32::try_from(if neg { -n } else { n }).ok()
}

/// Whether one entry makes git run a program; the reason names the key, never its value.
fn runs_code(e: &Entry) -> Option<String> {
    PROGRAM_KEYS.iter().find_map(|f| {
        let k = f.keys.iter().find(|k| key_matches(k, e))?;
        value_runs(f.runs, e.value.as_deref())
            .then(|| format!("{} runs a program ({})", e.shown(k.ends_with(".*")), f.family))
    })
}

/// One `key = value` of a config file. Section and key are lower-cased (git compares them case-insensitively);
/// a subsection is kept as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub section: String,
    pub subsection: Option<String>,
    pub key: String,
    /// `None` for a bare key (`[core] fsmonitor`), which git reads as true.
    pub value: Option<String>,
}

impl Entry {
    /// The key as git prints it (`section.subsection.key`), which the corpus tests compare with git's own output. A
    /// reason uses [`Entry::shown`].
    #[cfg(test)]
    fn name(&self) -> String {
        named(&self.section, self.subsection.as_deref(), &self.key)
    }

    /// The key as a reason may show it: its section, subsection and key each only when plain characters, else `*`, since
    /// a subsection can be a URL (`url.<base>.insteadOf`, `credential.<url>.helper`). `any_key` says the key was matched
    /// whatever its name: then a hidden subsection hides it too, since a name cut at a NUL is split again and its key
    /// can be the end of that URL ([`entry`]).
    fn shown(&self, any_key: bool) -> String {
        fn part(s: &str) -> &str {
            if is_plain(s) { s } else { "*" }
        }
        let sub = self.subsection.as_deref().map(part);
        let key = if any_key && sub == Some("*") { "*" } else { part(&self.key) };
        named(part(&self.section), sub, key)
    }
}

/// `section.subsection.key`, as git prints a key; a key before any section header is its bare name.
fn named(section: &str, subsection: Option<&str>, key: &str) -> String {
    match subsection {
        Some(s) => format!("{section}.{s}.{key}"),
        None if section.is_empty() => key.into(),
        None => format!("{section}.{key}"),
    }
}

/// Why a config file is not read: the 1-based line git's own reader names when it stops (the line its last read
/// character ended, the end of the file counting as one more).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unparsed {
    pub line: usize,
}

/// Parses a config file by git's own grammar (config.c: `git_parse_source`, `get_base_var`,
/// `get_extended_base_var`, `get_value`, `parse_value`), or says at which line git would refuse the file. A file git
/// refuses is not read at all, so nothing is taken from it: no entry before the bad line either. The grammar:
/// `[section]`, `[section "sub"]` (subsection kept as written, `\` taking the next character), the legacy
/// `[section.sub]` (lowercased); `key` or `key = value` (key starts with a letter, then letters, digits and `-`);
/// in a value, `"` toggles quoting, `\n \t \b \\ \"` are escapes and any other is an error, `\` at a line's end
/// continues the value, `#` or `;` outside quotes starts a comment that runs to the line's end and never continues,
/// a raw newline inside quotes is an error, and whitespace is dropped at a value's ends and kept as written between; a
/// leading UTF-8 BOM is skipped, `\r\n` is a newline, and a key before any header has the empty section.
pub fn parse(text: &str) -> Result<Vec<Entry>, Unparsed> {
    let mut cs =
        Source { chars: text.strip_prefix('\u{feff}').unwrap_or(text).chars().peekable(), line: 1, eof: false };
    let mut out = Vec::new();
    // A key before any section header is read by git as a bare name: the empty section.
    let mut base: (String, Option<String>) = (String::new(), None);
    let mut comment = false;
    loop {
        let c = cs.next();
        if c == '\n' {
            if cs.eof {
                return Ok(out);
            }
            comment = false;
            continue;
        }
        if comment || is_space(c) {
            continue;
        }
        if c == '#' || c == ';' {
            comment = true;
            continue;
        }
        if c == '[' {
            base = cs.base_var().ok_or(Unparsed { line: cs.line })?;
            continue;
        }
        if !c.is_ascii_alphabetic() {
            return Err(Unparsed { line: cs.line });
        }
        let (key, value) = cs.value(c).ok_or(Unparsed { line: cs.line })?;
        out.push(entry(&base, key, value));
    }
}

/// The entry git records for `key` under `base`. git builds the whole name `section.sub.key` and hands it on as a C
/// string, so a NUL in the subsection cuts the NAME there, the variable included: `[user "a\0b"] name = v` is the
/// key `user.a`. The cut name is split again as git splits a key, at its first and last dot.
fn entry(base: &(String, Option<String>), key: String, value: Option<String>) -> Entry {
    let (section, subsection) = (base.0.clone(), base.1.clone());
    let Some(cut) = subsection.as_deref().and_then(|s| s.find('\0').map(|i| &s[..i])) else {
        return Entry { section, subsection, key, value };
    };
    let name = format!("{section}.{cut}");
    let (first, last) = (name.find('.').unwrap_or(0), name.rfind('.').unwrap_or(0));
    let sub = (first < last).then(|| name[first + 1..last].to_string());
    Entry { section: name[..first].to_string(), subsection: sub, key: name[last + 1..].to_string(), value }
}

/// git's `isspace`: space, tab, newline and carriage return, nothing else.
fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

/// git's `iskeychar`.
fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-'
}

/// The characters of a config file as git's `get_next_char` hands them out: `\r\n` is `\n`, and the end of the file
/// is a `\n` with `eof` set.
struct Source<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
    line: usize,
    eof: bool,
}

impl Source<'_> {
    fn next(&mut self) -> char {
        let c = match self.chars.next() {
            Some('\r') if self.chars.peek() == Some(&'\n') => self.chars.next().unwrap(),
            Some(c) => c,
            None => {
                self.eof = true;
                '\n'
            }
        };
        if c == '\n' {
            self.line += 1;
        }
        c
    }

    /// After a `[`: the section name and subsection, through the closing `]` (`get_base_var`).
    fn base_var(&mut self) -> Option<(String, Option<String>)> {
        let mut name = String::new();
        loop {
            let c = self.next();
            if self.eof {
                return None;
            }
            if c == ']' {
                if name.is_empty() {
                    return None;
                }
                return Some(match name.split_once('.') {
                    Some((n, sub)) => (n.to_string(), Some(sub.to_string())),
                    None => (name, None),
                });
            }
            if is_space(c) {
                let sub = self.extended_base_var(c)?;
                if name.is_empty() {
                    return None;
                }
                return Some((name, Some(sub)));
            }
            if !is_key_char(c) && c != '.' {
                return None;
            }
            name.push(c.to_ascii_lowercase());
        }
    }

    /// A header that ran off its line: git names the line it was on, not the one after (`error_incomplete_line`).
    fn incomplete_line<T>(&mut self) -> Option<T> {
        self.line -= 1;
        None
    }

    /// `[name "sub"]` after the name: the subsection as written (`get_extended_base_var`).
    fn extended_base_var(&mut self, mut c: char) -> Option<String> {
        loop {
            if c == '\n' {
                return self.incomplete_line();
            }
            c = self.next();
            if !is_space(c) {
                break;
            }
        }
        if c != '"' {
            return None;
        }
        let mut sub = String::new();
        loop {
            let mut c = self.next();
            if c == '\n' {
                return self.incomplete_line();
            }
            if c == '"' {
                break;
            }
            if c == '\\' {
                c = self.next();
                if c == '\n' {
                    return self.incomplete_line();
                }
            }
            sub.push(c);
        }
        (self.next() == ']').then_some(sub)
    }

    /// A key starting with `first`, and its value, through the end of its line (`get_value`).
    fn value(&mut self, first: char) -> Option<(String, Option<String>)> {
        let mut key = first.to_ascii_lowercase().to_string();
        let mut c;
        loop {
            c = self.next();
            if self.eof || !is_key_char(c) {
                break;
            }
            key.push(c.to_ascii_lowercase());
        }
        while c == ' ' || c == '\t' {
            c = self.next();
        }
        if c == '\n' {
            return Some((key, None));
        }
        if c != '=' {
            return None;
        }
        Some((key, Some(self.parse_value()?)))
    }

    /// The text after `=`, through the end of its line (`parse_value`).
    fn parse_value(&mut self) -> Option<String> {
        let (mut quote, mut comment) = (false, false);
        let mut space = String::new();
        let mut v = String::new();
        loop {
            let mut c = self.next();
            if c == '\n' {
                if quote {
                    // git reports the line the open quote ran off, not the one after it.
                    self.line -= 1;
                    return None;
                }
                // git hands a value on as a C string: it ends at the first NUL.
                v.truncate(v.find('\0').unwrap_or(v.len()));
                return Some(v);
            }
            if comment {
                continue;
            }
            if is_space(c) && !quote {
                if !v.is_empty() {
                    space.push(c);
                }
                continue;
            }
            if !quote && (c == ';' || c == '#') {
                comment = true;
                continue;
            }
            v.push_str(&space);
            space.clear();
            if c == '\\' {
                c = match self.next() {
                    '\n' => continue,
                    't' => '\t',
                    'b' => '\u{8}',
                    'n' => '\n',
                    c @ ('\\' | '"') => c,
                    _ => return None,
                };
                v.push(c);
                continue;
            }
            if c == '"' {
                quote = !quote;
                continue;
            }
            v.push(c);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // --- the config parser ---

    #[test]
    fn parses_sections_subsections_values_and_comments() {
        let e = parse(
            "# c\n[core]\n\tpager = \"less -R\" ; comment\n\tfsmonitor\n[diff \"Sub \\\"q\\\"\"]\n textconv=a\\\n b\n[Alias] st = !sh -c x\n[remote.origin]\nuploadpack = u\n",
        )
        .unwrap();
        let pairs: Vec<(String, Option<String>)> = e.iter().map(|e| (e.name(), e.value.clone())).collect();
        assert_eq!(
            pairs,
            [
                ("core.pager".into(), Some("less -R".into())),
                ("core.fsmonitor".into(), None),
                ("diff.Sub \"q\".textconv".into(), Some("a b".into())),
                ("alias.st".into(), Some("!sh -c x".into())),
                ("remote.origin.uploadpack".into(), Some("u".into())),
            ]
        );
    }

    /// One entry as read: its name and value.
    type Read = (String, Option<String>);

    /// What `git config -f <file> --list -z` reads from `file`: each entry's name and value, or `Err(line)` when git
    /// refuses the file. `None` when there is no git to ask.
    fn git_reads(file: &Path) -> Option<Result<Vec<Read>, usize>> {
        let out = std::process::Command::new("git")
            .args(["config", "--no-includes", "-f"])
            .arg(file)
            .args(["--list", "-z"])
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("LC_ALL", "C")
            .output()
            .ok()?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let line =
                err.split("bad config line ").nth(1).and_then(|t| t.split(' ').next()).and_then(|n| n.parse().ok());
            return Some(Err(line.unwrap_or_else(|| panic!("{}: git failed: {err}", file.display()))));
        }
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let entries = text
            .split_terminator('\0')
            .map(|r| match r.split_once('\n') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (r.to_string(), None),
            })
            .collect();
        Some(Ok(entries))
    }

    /// The host reads a repository's config by git's own grammar: for every file of the corpus it reads exactly the
    /// entries git reads, and refuses exactly the files git refuses, at the same line.
    #[test]
    fn every_corpus_file_is_read_exactly_as_git_reads_it() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gitconfig");
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
        files.sort();
        assert!(files.len() >= 30, "the corpus is at {}", dir.display());
        let (mut read, mut refused) = (0, 0);
        for f in &files {
            let Some(want) = git_reads(f) else {
                eprintln!("skipped: no git on PATH, so the corpus was not compared against git");
                return;
            };
            let text = String::from_utf8_lossy(&std::fs::read(f).unwrap()).into_owned();
            let got = parse(&text).map(|es| es.iter().map(|e| (e.name(), e.value.clone())).collect::<Vec<_>>());
            let got = got.map_err(|u| u.line);
            assert_eq!(got, want, "{}", f.display());
            if want.is_ok() { read += 1 } else { refused += 1 }
        }
        assert!(read > 0 && refused > 0, "the corpus holds files git reads and files it refuses");
    }

    /// A file git would refuse is not read, so the host cannot say what it runs: the repository runs code, and the
    /// reason names the file and line, never a value from it.
    #[test]
    fn a_config_git_would_refuse_makes_the_repository_ask() {
        for (cfg, line) in [("[core]\n\tk = \"open\n\tpager = less\n", 2), ("[core]\n\tk = a\\qb\n", 2), ("[core\n", 1)]
        {
            let (_d, root) = repo_with(cfg);
            let r = inspect(&root).unwrap();
            assert!(r.runs_code, "{cfg}");
            // The whole reason, so no value is in it. Searching it for a short value would also search the random name of
            // the temporary directory.
            let file = root.join(".git/config");
            assert_eq!(r.reasons, [format!("{} is not a config git reads (line {line})", file.display())], "{cfg}");
        }
    }

    /// Where git stops on a line that runs on or a file that ends early, the host names the same line.
    #[test]
    fn a_refused_file_names_the_line_git_names() {
        let d = tempfile::tempdir().unwrap();
        for (i, text) in [
            "[core]\nk = \"a\\\n\"b\"\n",
            "[core]\nk = \"a\\\n",
            "[core]\n[",
            "[s \" a\"\n\u{fc}\"]\nk = v\n",
            "[core\n\tk = v\n",
            "[d \"x\n\"]\n",
            "[core]\n\tk = a\\qb\n\tj = c\n",
        ]
        .iter()
        .enumerate()
        {
            let f = d.path().join(format!("{i}.cfg"));
            std::fs::write(&f, text).unwrap();
            let Some(want) = git_reads(&f) else {
                eprintln!("skipped: no git on PATH, so the lines were not compared against git");
                return;
            };
            let got = parse(text).map(|es| es.iter().map(|e| (e.name(), e.value.clone())).collect::<Vec<_>>());
            assert_eq!(got.map_err(|u| u.line), want, "{text:?}");
        }
    }

    /// git hands a value on as a C string: it ends at its first NUL.
    #[test]
    fn a_value_ends_at_its_first_nul() {
        let e = parse("[core]\n\tpager = less\0-R\n").unwrap();
        assert_eq!((e[0].name(), e[0].value.as_deref()), ("core.pager".into(), Some("less")));
    }

    /// git hands the whole name `section.sub.key` on as a C string, so a NUL in a subsection cuts the name there,
    /// variable included. Each expected name is what `git config --list` printed for that file.
    #[test]
    fn a_nul_in_a_subsection_cuts_the_whole_name_as_git_does() {
        for (text, want) in [
            ("[user \"a\0b\"]\n\tname = v\n", "user.a"),
            ("[core \"fsmonitor\0x\"]\n\tk = /bin/x\n", "core.fsmonitor"),
            ("[remote \"o.url\0z\"]\n\tk = ext::sh\n", "remote.o.url"),
            ("[core \"Pager\0\"]\n\tk = less\n", "core.Pager"),
            ("[user \"\0\"]\n\tk = v\n", "user."),
            ("[a \"b.c.d\0e\"]\n\tk = v\n", "a.b.c.d"),
        ] {
            let e = parse(text).unwrap();
            assert_eq!(e.iter().map(Entry::name).collect::<Vec<_>>(), [want], "{text:?}");
        }
        let e = parse("[remote \"o.url\0z\"]\n\tk = ext::sh\n").unwrap();
        assert_eq!(
            (e[0].section.as_str(), e[0].subsection.as_deref(), e[0].key.as_str()),
            ("remote", Some("o"), "url")
        );
    }

    /// A key git runs as a program, reached by cutting a subsection at a NUL, makes the repository ask: git reads
    /// `[core "fsmonitor\0x"] k = /bin/x` as `core.fsmonitor = /bin/x`.
    #[test]
    fn a_program_key_reached_through_a_subsection_nul_asks() {
        let (_d, root) = repo_with("[core \"fsmonitor\0x\"]\n\tk = /bin/x\n");
        assert!(inspect(&root).unwrap().runs_code, "core.fsmonitor cut out of a subsection asks");
        let (_d, root) = repo_with("[user \"a\0b\"]\n\tname = v\n");
        assert!(!inspect(&root).unwrap().runs_code, "a harmless cut key does not ask");
        // git follows `include.path` cut out of a subsection the same way (`git config --includes --list`).
        let (_d, root) = repo_with_files(
            "[include \"path\0x\"]\n\tk = extra.cfg\n",
            &[("extra.cfg", "[core]\n\tfsmonitor = /bin/y\n")],
        );
        assert!(inspect(&root).unwrap().runs_code, "an include cut out of a subsection is followed");
    }

    /// A repository whose `.git` holds `files` besides its config.
    fn repo_with_files(config: &str, files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
        let (d, root) = repo_with(config);
        for (name, text) in files {
            let p = root.join(".git").join(name);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        }
        (d, root)
    }

    /// An include path is read as git reads it, up to its first NUL, so what it names is followed.
    #[test]
    fn an_include_path_is_read_up_to_its_first_nul() {
        let (_d, root) =
            repo_with_files("[include]\n\tpath = extra.cfg\0x\n", &[("extra.cfg", "[core]\n\tfsmonitor = /x\n")]);
        let r = inspect(&root).unwrap();
        assert!(r.runs_code && r.reasons.iter().any(|w| w.starts_with("core.fsmonitor")), "{:?}", r.reasons);
        let (_d, root) = repo_with("[include]\n\tpath = \0extra.cfg\n");
        assert!(inspect(&root).unwrap().runs_code, "an include that is empty up to its NUL asks");
    }

    /// An include that comes back to a file on its own chain is a cycle git refuses, so it asks; one file included by
    /// two others (a diamond) is read twice by git and is not a cycle.
    #[test]
    fn an_include_cycle_asks_and_a_diamond_does_not() {
        for (cfg, files) in [
            ("[include]\n\tpath = config\n", vec![]),
            (
                "[include]\n\tpath = a.cfg\n",
                vec![("a.cfg", "[include]\n\tpath = b.cfg\n"), ("b.cfg", "[include]\n\tpath = a.cfg\n")],
            ),
        ] {
            let (_d, root) = repo_with_files(cfg, &files);
            let r = inspect(&root).unwrap();
            assert!(r.runs_code, "{cfg}");
            assert!(r.reasons.iter().any(|w| w.contains("nest deeper")), "{:?}", r.reasons);
        }
        let (_d, root) = repo_with_files(
            "[include]\n\tpath = a.cfg\n\tpath = b.cfg\n",
            &[
                ("a.cfg", "[include]\n\tpath = c.cfg\n"),
                ("b.cfg", "[include]\n\tpath = c.cfg\n"),
                ("c.cfg", "[user]\n\tname = x\n"),
            ],
        );
        let r = inspect(&root).unwrap();
        assert!(!r.runs_code, "{:?}", r.reasons);
    }

    /// The host follows at most 64 config files, the repository's own included, however shallow they are: one more
    /// asks.
    #[test]
    fn more_include_reads_than_the_host_follows_ask_within_the_depth_limit() {
        // 1 + 63 files is the most the host follows; 1 + 64 is one more.
        for (n, asks) in [(63, false), (64, true)] {
            let cfg = format!("[include]\n{}", "\tpath = c.cfg\n".repeat(n));
            let (_d, root) = repo_with_files(&cfg, &[("c.cfg", "[user]\n\tname = x\n")]);
            let r = inspect(&root).unwrap();
            assert_eq!(r.runs_code, asks, "{n} includes: {:?}", r.reasons);
            assert_eq!(r.reasons.iter().any(|w| w.contains("read more files")), asks, "{:?}", r.reasons);
        }
    }

    /// Only an include that is not there is missing; one the host cannot resolve for any other reason asks.
    #[cfg(unix)]
    #[test]
    fn an_include_that_cannot_be_resolved_asks_and_a_missing_one_does_not() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, root) =
            repo_with_files("[include]\n\tpath = locked/x.cfg\n", &[("locked/x.cfg", "[core]\n\tfsmonitor = /x\n")]);
        let locked = root.join(".git/locked");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let r = inspect(&root).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Run as root the directory stays searchable, the include is read, and the key it names asks instead.
        assert!(r.runs_code, "{:?}", r.reasons);
        let (_d, root) = repo_with("[include]\n\tpath = missing.cfg\n");
        assert!(!inspect(&root).unwrap().runs_code);
    }

    #[test]
    fn a_reason_names_a_key_and_a_subsection_only_when_it_is_plain_characters() {
        for (cfg, shown) in [
            ("[url \"https://u:VALUE@h.example/\"]\ninsteadOf = https://VALUE/", "url.*.insteadof"),
            ("[url \"u@h.example:VALUE\"]\npushInsteadOf = VALUE", "url.*.pushinsteadof"),
            ("[credential \"https://u:VALUE@h.example\"]\nhelper = VALUE", "credential.*.helper"),
            ("[remote \"https://u:VALUE@h.example/r\"]\nuploadpack = VALUE", "remote.*.uploadpack"),
            ("[includeIf \"hasconfig:remote.*.url:https://u:VALUE@h.example/**\"]\npath = ~/VALUE", "includeif.*.path"),
            ("[filter \"lfs\"]\nsmudge = VALUE", "filter.lfs.smudge"),
        ] {
            let (_d, root) = repo_with(cfg);
            let r = inspect(&root).unwrap();
            assert!(r.runs_code, "{cfg}");
            assert!(r.reasons.iter().any(|w| w.contains(shown)), "{cfg}: {:?}", r.reasons);
            let all = format!("{:?}", r.reasons);
            assert!(!all.contains("VALUE") && !all.contains("h.example"), "{cfg}: {all}");
        }
    }

    #[test]
    fn plain_characters_are_letters_digits_and_a_few_marks_to_sixty_four() {
        for plain in ["a", "Z9", "a/b", "a.b_c-d", &"x".repeat(63), &"x".repeat(64)] {
            assert!(is_plain(plain), "{plain:?}");
        }
        for not in ["", &"x".repeat(65), "é", "a b", "a:b", "a@b", "a\nb", "*"] {
            assert!(!is_plain(not), "{not:?}");
        }
    }

    /// No table key has such a section, so this holds `shown` itself.
    #[test]
    fn a_section_is_shown_only_when_it_is_plain_characters() {
        let e = Entry { section: "a:b".into(), subsection: None, key: "k".into(), value: None };
        assert_eq!(e.shown(false), "*.k");
    }

    /// Every key a reason names is plain characters and bounded, for a name git splits again at a NUL as well as for one
    /// written plainly.
    #[test]
    fn a_reason_names_a_key_only_when_it_is_plain_characters() {
        let long = "k".repeat(300);
        for (cfg, reason) in [
            ("[alias \"https://u:VALUE@h\0x\"]\nk = v".to_string(), "alias.* runs a program (alias)"),
            ("[alias \"https://u:VALUE@h.example\0x\"]\nk = v".to_string(), "alias.*.* runs a program (alias)"),
            ("[filter \"a.https://u:VALUE@h\0x\"]\nk = v".to_string(), "filter.a.* runs a program (filter)"),
            ("[pager \"https://u:VALUE@h.example/\0x\"]\nk = v".to_string(), "pager.*.* runs a program (pager)"),
            (format!("[alias]\n{long} = v"), "alias.* runs a program (alias)"),
            ("[alias]\nst = v".to_string(), "alias.st runs a program (alias)"),
            ("[filter \"lfs\"]\nsmudge = v".to_string(), "filter.lfs.smudge runs a program (filter)"),
        ] {
            let (_d, root) = repo_with(&cfg);
            assert_eq!(inspect(&root).unwrap().reasons, [reason], "{cfg:?}");
        }
    }

    #[test]
    fn a_reason_about_an_include_the_host_does_not_follow_names_only_its_key() {
        let out = tempfile::tempdir().unwrap();
        let file = out.path().join("VALUE.cfg");
        std::fs::write(&file, "").unwrap();
        let (_d, root) = repo_with(&format!("[include]\npath = {}\n", file.display()));
        assert_eq!(inspect(&root).unwrap().reasons, ["include.path: an include outside the repository"]);
        // Through a regular file: ENOTDIR, whose text is the system's.
        let (_d, root) = repo_with("[include]\npath = config/VALUE\n");
        let notdir = std::fs::canonicalize(root.join(".git/config/VALUE")).unwrap_err();
        assert_eq!(
            inspect(&root).unwrap().reasons,
            [format!("include.path: the include could not be resolved: {notdir}")]
        );
    }

    #[test]
    fn a_reason_about_the_repositorys_own_config_names_the_file() {
        let (_d, root) = repo_with("[broken\n");
        let at = root.join(".git/config").canonicalize().unwrap();
        let reasons = inspect(&root).unwrap().reasons;
        assert_eq!(reasons.len(), 1, "{reasons:?}");
        assert!(reasons[0].starts_with(&format!("{} is not a config git reads (line ", at.display())), "{reasons:?}");
    }

    #[test]
    fn a_path_a_gitfile_or_commondir_names_is_bounded_in_the_reason() {
        let reason = |file: &str, text: String| {
            let (_d, root) = repo_with("");
            if file == ".git" {
                std::fs::remove_dir_all(root.join(".git")).unwrap();
            }
            std::fs::write(root.join(file), text).unwrap();
            let r = inspect(&root).unwrap();
            assert_eq!(r.reasons.len(), 1, "{:?}", r.reasons);
            r.reasons[0].clone()
        };
        for (file, prefix, head) in
            [(".git", "gitdir: ", ".git points at "), (".git/commondir", "", "commondir points at ")]
        {
            let shown = |path: &str| {
                let why = reason(file, format!("{prefix}{path}\n"));
                why.strip_prefix(head).unwrap().strip_suffix(", which does not resolve").unwrap().to_string()
            };
            let at = format!("/{}", "é".repeat(MAX_SHOWN_PATH - 1));
            assert_eq!(shown(&at), at, "a path of exactly the bound is whole");
            assert_eq!(shown(&format!("{at}x")), format!("{at}…"));
            assert_eq!(shown(&format!("/{}", "a/".repeat(100_000))).chars().count(), MAX_SHOWN_PATH + 1);
            assert_eq!(shown("/missing\nsecond\tline"), "/missing?second?line");
        }
    }

    #[test]
    fn a_reason_about_an_included_file_does_not_name_its_path() {
        for (bytes, why) in [
            (b"[broken\n".to_vec(), "is not a config git reads (line "),
            (b"# \xff\n".to_vec(), "is not UTF-8 text the host reads"),
            (vec![b'#'; MAX_CONFIG_BYTES as usize + 1], "is larger than the host reads"),
        ] {
            let (_d, root) = repo_with("[include]\npath = VALUE.cfg\n");
            std::fs::write(root.join(".git/VALUE.cfg"), bytes).unwrap();
            let r = inspect(&root).unwrap();
            assert_eq!(r.reasons.len(), 1, "{:?}", r.reasons);
            assert!(r.reasons[0].starts_with(&format!("a config the repository includes {why}")), "{:?}", r.reasons);
        }
        let (_d, root) = repo_with("[include]\npath = VALUE\n");
        std::fs::create_dir(root.join(".git/VALUE")).unwrap();
        assert_eq!(inspect(&root).unwrap().reasons, ["a config the repository includes is not a regular file"]);
    }

    /// A config or an include that is not a regular file (a FIFO) asks without being opened, so it never blocks.
    #[cfg(unix)]
    #[test]
    fn a_config_that_is_not_a_regular_file_asks_without_being_opened() {
        let (_d, root) = repo_with("[include]\n\tpath = pipe\n");
        let ok = std::process::Command::new("mkfifo").arg(root.join(".git/pipe")).status().is_ok_and(|s| s.success());
        if !ok {
            eprintln!("skipped: no mkfifo");
            return;
        }
        let r = inspect(&root).unwrap();
        assert!(r.runs_code && r.reasons.iter().any(|w| w.ends_with("is not a regular file")), "{:?}", r.reasons);
    }

    /// git reads raw bytes and the host reads text: a config that is not UTF-8 asks.
    #[test]
    fn a_config_that_is_not_utf8_asks() {
        let (_d, root) = repo_with("");
        std::fs::write(root.join(".git/config"), b"[include]\n\tpath = extra\xff.cfg\n").unwrap();
        let r = inspect(&root).unwrap();
        assert!(
            r.runs_code && r.reasons.iter().any(|w| w.ends_with("is not UTF-8 text the host reads")),
            "{:?}",
            r.reasons
        );
    }

    // --- the work tree an index is of ---

    /// The work tree the host takes for the repository at `dir` and the one git does, for a `config` and a
    /// `config.worktree` of its own.
    fn work_trees(dir: &Path, gitdir: &Path, common: &Path, config: &str, own: &str) -> (Option<PathBuf>, PathBuf) {
        std::fs::write(common.join("config"), format!("[core]\n\trepositoryformatversion = 1\n{config}")).unwrap();
        std::fs::write(gitdir.join("config.worktree"), own).unwrap();
        let mut git = std::process::Command::new("git");
        git.args(["rev-parse", "--show-toplevel"]).current_dir(dir);
        git.env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1");
        let top = String::from_utf8(git.output().unwrap().stdout).unwrap();
        let host = index_facts(gitdir, common).map(|(_, w)| w.map_or(dir.into(), |w| w.canonicalize().unwrap()));
        (host, top.trim_end().into())
    }

    #[test]
    fn the_work_tree_is_the_one_git_takes() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path().canonicalize().unwrap();
        let git = |args: &[&str]| {
            let id = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"];
            assert!(std::process::Command::new("git").args(id).args(args).current_dir(&r).status().unwrap().success());
        };
        git(&["init", "-q", "m"]);
        git(&["-C", "m", "commit", "-q", "--allow-empty", "-m", "a"]);
        git(&["-C", "m", "worktree", "add", "-q", "../w"]);
        for n in ["shared", "own"] {
            std::fs::create_dir(r.join(n)).unwrap();
        }
        let (main, linked) = (r.join("m/.git"), r.join("m/.git/worktrees/w"));
        let own = format!("[core]\n\tworktree = {}\n", r.join("own").display());
        let shared = format!("[core]\n\tworktree = {}\n", r.join("shared").display());
        // The extension's line, and whether git takes it as on.
        for (line, on) in [
            ("", false),
            ("worktreeConfig", true),
            ("worktreeConfig =", false),
            ("worktreeConfig = 0", false),
            ("worktreeConfig = 00", false),
            ("worktreeConfig = -0", false),
            ("worktreeConfig = Off", false),
            ("worktreeConfig = 2", true),
            ("worktreeConfig = YES", true),
        ] {
            let extension = format!("[extensions]\n\t{line}\n");
            let both = format!("{extension}{shared}");
            for (config, own, in_main, in_linked) in [
                (&both, &own, if on { "own" } else { "shared" }, if on { "own" } else { "w" }),
                (&both, &String::new(), "shared", if on { "shared" } else { "w" }),
                (&extension, &own, if on { "own" } else { "m" }, if on { "own" } else { "w" }),
            ] {
                let (host, git) = work_trees(&r.join("m"), &main, &main, config, own);
                assert_eq!((host, git), (Some(r.join(in_main)), r.join(in_main)), "{line:?}, main, {config}{own}");
                let (host, git) = work_trees(&r.join("w"), &linked, &main, config, own);
                assert_eq!(
                    (host, git),
                    (Some(r.join(in_linked)), r.join(in_linked)),
                    "{line:?}, linked, {config}{own}"
                );
            }
        }
        // A `commondir` file makes it another work tree's, with its own directory in it too.
        std::fs::write(main.join("commondir"), ".\n").unwrap();
        let (host, git) = work_trees(&r.join("m"), &main, &main, &shared, "");
        assert_eq!((host, git), (Some(r.join("m")), r.join("m")));
        // Values git refuses, and numbers in a form the host does not read.
        for line in ["worktreeConfig = maybe", "worktreeConfig = 0x0", "worktreeConfig = 0k"] {
            let config = format!("[extensions]\n\t{line}\n");
            assert_eq!(work_trees(&r.join("m"), &main, &main, &config, "").0, None, "{line}");
        }
        for value in ["worktree", "worktree ="] {
            let own = format!("[core]\n\t{value}\n");
            let on = "[extensions]\n\tworktreeConfig = true\n";
            assert_eq!(work_trees(&r.join("m"), &main, &main, on, &own).0, None, "{value}");
        }
    }

    // --- the keys that run a program ---

    fn repo_with(config: &str) -> (tempfile::TempDir, PathBuf) {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        make_repository(&root.join(".git"));
        std::fs::write(root.join(".git/config"), config).unwrap();
        (d, root)
    }

    /// What git asks of a repository's directory, and no config.
    fn make_repository(git_dir: &Path) {
        for d in ["objects", "refs"] {
            std::fs::create_dir_all(git_dir.join(d)).unwrap();
        }
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    }

    #[test]
    fn a_head_is_a_ref_or_a_whole_object_id_in_a_regular_file() {
        let d = tempfile::tempdir().unwrap();
        let head = d.path().join("HEAD");
        let reads = |text: &[u8]| {
            std::fs::write(&head, text).unwrap();
            reads_as_head(&head)
        };
        let (sha1, sha256) = ("a1".repeat(20), "B2".repeat(32));
        let long = format!("ref: refs/heads/{}\n", "n".repeat(400));
        for ok in ["ref: refs/heads/main\n", "ref:refs/x", "ref: \t\r\n refs/heads/.invalid\n", &long, &sha1, &sha256] {
            assert!(reads(ok.as_bytes()), "{ok:?}");
        }
        assert!(reads(format!("{sha1}\n").as_bytes()));
        // pin: after `ref:` git passes over these four characters and no other (measured with git 2.56).
        for b in 0..=32u8 {
            let skipped = matches!(b, b' ' | b'\t' | b'\n' | b'\r');
            assert_eq!(reads(&[b"ref:", &[b][..], b"refs/heads/main\n"].concat()), skipped, "{b:#04x}");
        }
        let far = format!("ref:{}refs/heads/main\n", " ".repeat(300));
        for no in ["", "\n", "ref:", "ref: heads/main", "refs/heads/main", "REF: refs/x", &sha1[1..], &far, "junk"] {
            assert!(!reads(no.as_bytes()), "{no:?}");
        }
        assert!(!reads(format!("{}g", &sha1[1..]).as_bytes()));
        std::fs::remove_file(&head).unwrap();
        assert!(!reads_as_head(&head), "absent");
        std::os::unix::fs::symlink("refs/heads/main", &head).unwrap();
        assert!(!reads_as_head(&head), "a symlink");
        std::fs::remove_file(&head).unwrap();
        std::fs::create_dir(&head).unwrap();
        assert!(!reads_as_head(&head), "a directory");
    }

    #[test]
    fn a_path_file_is_read_to_its_line_end_and_no_further() {
        assert_eq!(named_path("../..\r\n\n"), "../..");
        assert_eq!(named_path(" a \n"), " a ");
        // Two repositories whose paths differ in a trailing blank: the file names the one with the blank.
        let (_d, root) = repo_with("");
        for (name, config) in [("kept", ""), ("kept ", "[core]\n\tfsmonitor = /x\n")] {
            make_repository(&root.join(name));
            std::fs::write(root.join(name).join("config"), config).unwrap();
        }
        let work = root.join("work");
        std::fs::create_dir(&work).unwrap();
        for by_commondir in [false, true] {
            if by_commondir {
                make_repository(&root.join("own"));
                std::fs::write(root.join("own/commondir"), "../kept \n").unwrap();
                std::fs::write(work.join(".git"), "gitdir: ../own\n").unwrap();
            } else {
                std::fs::write(work.join(".git"), "gitdir: ../kept \n").unwrap();
            }
            let r = inspect(&work).unwrap();
            assert_eq!(r.common_dir, Some(root.join("kept ")), "by commondir: {by_commondir}");
            assert!(r.runs_code && r.reasons[0].starts_with("core.fsmonitor"), "{:?}", r.reasons);
        }
    }

    /// Every name `inspect` opens on the way to a repository, each as a FIFO: none is opened, and the answer is the
    /// fixed reason, last. The bound makes a row that waits fail.
    #[test]
    fn a_name_on_the_way_to_a_repository_that_is_a_fifo_is_not_opened() {
        for name in [".git", ".git/HEAD", ".git/commondir", "the gitfile's target", ".git/objects", ".git/refs"] {
            let (_d, root) = repo_with("");
            let fifo = if name.starts_with(".git") { root.join(name) } else { root.join("target") };
            if fifo.is_dir() {
                std::fs::remove_dir_all(&fifo).unwrap();
            } else if fifo.exists() {
                std::fs::remove_file(&fifo).unwrap();
            }
            assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
            if !name.starts_with(".git") {
                std::fs::remove_dir_all(root.join(".git")).unwrap();
                std::fs::write(root.join(".git"), "gitdir: target\n").unwrap();
            }
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(inspect(&root));
            });
            let r = rx.recv_timeout(std::time::Duration::from_secs(10)).expect(name).unwrap();
            assert!(r.runs_code, "{name}");
            assert_eq!(r.reasons.last().map(String::as_str), Some(NOT_SEEN), "{name}: {:?}", r.reasons);
            assert_eq!(r.remotes, Err(NOT_SEEN.into()), "{name}");
            assert_eq!((r.git_dir, r.common_dir), (None, None), "{name}");
        }
    }

    #[test]
    fn a_path_file_past_the_size_the_host_reads_runs_code() {
        let (_d, root) = repo_with("");
        let long = "x".repeat(MAX_CONFIG_BYTES as usize + 1);
        std::fs::write(root.join(".git/commondir"), &long).unwrap();
        let r = inspect(&root).unwrap();
        assert!(r.runs_code && r.reasons[0].ends_with("it is larger than the host reads"), "{:?}", r.reasons);
        assert_eq!(r.reasons.last().map(String::as_str), Some(NOT_SEEN));
        let sub = root.join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join(".git"), format!("gitdir: ../.git{}", "\n".repeat(MAX_CONFIG_BYTES as usize))).unwrap();
        let r = inspect(&sub).unwrap();
        assert!(r.runs_code && r.reasons.len() == 1, "{:?}", r.reasons);
    }

    /// Git stops at a gitfile that points nowhere, so its reason is its own.
    #[test]
    fn a_gitfile_that_points_nowhere_runs_code_with_its_own_reason() {
        let (_d, root) = repo_with("");
        let sub = root.join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join(".git"), "gitdir: ../nowhere\n").unwrap();
        let r = inspect(&sub).unwrap();
        assert_eq!(r.root, sub);
        assert!(r.runs_code && r.reasons.len() == 1, "{:?}", r.reasons);
        assert!(r.reasons[0].contains("which does not resolve"), "{:?}", r.reasons);
    }

    #[test]
    fn a_plain_repository_runs_nothing() {
        let (_d, root) =
            repo_with("[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = x\n");
        let r = inspect(&root.join("sub/dir")).unwrap();
        assert_eq!(r.root, root);
        assert!(!r.runs_code, "{:?}", r.reasons);
        assert_eq!(inspect(Path::new("/")), None);
    }

    #[test]
    fn a_commondir_that_does_not_resolve_runs_code() {
        // Falling back to the worktree's own gitdir would skip the shared config and report false.
        let (_d, root) = repo_with("[core]\n\tbare = false\n");
        std::fs::write(root.join(".git/commondir"), "../missing\n").unwrap();
        let r = inspect(&root).unwrap();
        assert!(r.runs_code);
        assert!(r.reasons[0].contains("does not resolve"), "{:?}", r.reasons);
    }

    #[test]
    fn a_commondir_that_cannot_be_read_runs_code() {
        // Only NotFound means a main worktree; any other read error could hide a shared config.
        let (_d, root) = repo_with("[core]\n\tbare = false\n");
        std::fs::create_dir(root.join(".git/commondir")).unwrap();
        let r = inspect(&root).unwrap();
        assert!(r.runs_code);
        assert!(r.reasons[0].contains("cannot be read"), "{:?}", r.reasons);
    }

    #[test]
    fn a_dot_git_that_cannot_be_stat_is_not_no_repository() {
        // No repository reads as runs-no-code, so only NotFound may pass a `.git` over. Beneath a file every
        // `.git` stat fails ENOTDIR, which is not a proof of absence.
        let d = tempfile::tempdir().unwrap();
        let f = d.path().canonicalize().unwrap().join("file");
        std::fs::write(&f, "x").unwrap();
        let r = inspect(&f.join("dir")).expect("an unreadable .git is reported, not skipped");
        assert!(r.runs_code);
        assert!(r.reasons[0].contains("cannot be read"), "{:?}", r.reasons);
    }

    #[test]
    fn every_key_that_runs_a_program_is_found() {
        for (cfg, key) in [
            ("[core]\nfsmonitor = /tmp/x", "core.fsmonitor"),
            ("[core]\nfsmonitor", "core.fsmonitor"),
            ("[CORE]\nPager = less", "core.pager"),
            ("[core]\nhooksPath = h", "core.hookspath"),
            ("[core]\nsshCommand = ssh -i k", "core.sshcommand"),
            ("[diff]\nexternal = x", "diff.external"),
            ("[diff \"pdf\"]\ntextconv = pdftotext", "diff.pdf.textconv"),
            ("[diff \"x\"]\ncommand = y", "diff.x.command"),
            ("[filter \"lfs\"]\nclean = git-lfs clean", "filter.lfs.clean"),
            ("[credential]\nhelper = store", "credential.helper"),
            ("[alias]\nx = !rm -rf /", "alias.x"),
            ("[alias]\nst = status", "alias.st"),
            ("[alias \"a.b\"]\ncommand = log", "alias.a.b.command"),
            ("[alias \"x\"]\ncommand = !prog", "alias.x.command"),
            ("[pager \"a\"]\nb = less", "pager.a.b"),
            ("[gpg]\nprogram = g", "gpg.program"),
            ("[remote \"o\"]\nuploadpack = u", "remote.o.uploadpack"),
        ] {
            let (_d, root) = repo_with(cfg);
            let r = inspect(&root).unwrap();
            assert!(r.runs_code, "{cfg}");
            assert!(r.reasons[0].starts_with(key), "{cfg}: {:?}", r.reasons);
        }
    }

    /// What a test writes for a key of each `Runs`: a value git runs, and one it does not (`None` when every value runs).
    /// Each running value carries `SECRET`, so a reason that names a value byte is caught.
    fn samples(runs: Runs) -> (&'static str, Option<&'static str>) {
        match runs {
            Runs::Always => ("/opt/SECRET", None),
            Runs::UnlessFalse => ("/opt/SECRET", Some("false")),
            Runs::UnlessCat => ("SECRET -R", Some("cat")),
            Runs::UnlessBool => ("SECRET -R", Some("true")),
            Runs::Bang => ("!SECRET", Some("SECRET")),
            Runs::AbsolutePath => ("/opt/SECRET", Some("smtp.example.com")),
            Runs::HelperUrl => ("ext::SECRET", Some("https://example.com/SECRET")),
        }
    }

    /// Every key of every family in `PROGRAM_KEYS` asks for a value git runs, written with the section and key upper
    /// case (git compares them case-insensitively), and names the key, never the value; a value git does not run asks
    /// nothing.
    #[test]
    fn every_program_key_in_the_table_asks_and_names_only_the_key() {
        let mut seen = 0;
        for f in PROGRAM_KEYS {
            let (runs, clean) = samples(f.runs);
            for pattern in f.keys {
                let parts: Vec<&str> = pattern.split('.').collect();
                let (section, subs, key): (_, &[Option<&str>], _) = match parts.as_slice() {
                    [s, k] => (*s, &[None], *k),
                    [s, "*", k] => (*s, &[Some("s")], *k),
                    [s, "?", k] => (*s, &[None, Some("s")], *k),
                    [s, sub, k] => (*s, &[Some(*sub)], *k),
                    _ => panic!("{pattern}"),
                };
                let key = if key == "*" { "anykey" } else { key };
                for sub in subs {
                    let header = match sub {
                        Some(s) => format!("[{} \"{s}\"]", section.to_ascii_uppercase()),
                        None => format!("[{}]", section.to_ascii_uppercase()),
                    };
                    let name = match sub {
                        Some(s) => format!("{section}.{s}.{key}"),
                        None => format!("{section}.{key}"),
                    };
                    let (_d, root) = repo_with(&format!("{header}\n\t{} = {runs}\n", key.to_ascii_uppercase()));
                    let r = inspect(&root).unwrap();
                    assert!(r.runs_code, "{pattern} ({name}) = {runs}");
                    assert_eq!(r.reasons, [format!("{name} runs a program ({})", f.family)], "{pattern}");
                    if let Some(clean) = clean {
                        let (_d, root) = repo_with(&format!("{header}\n\t{key} = {clean}\n"));
                        let r = inspect(&root).unwrap();
                        assert!(!r.runs_code, "{pattern} ({name}) = {clean}: {:?}", r.reasons);
                    }
                    seen += 1;
                }
            }
        }
        assert!(seen >= 50, "the table was enumerated ({seen} keys)");
    }

    /// git reads `uploadpack.packObjectsHook` only from the person's own config, never the repository's, so a
    /// repository that sets it runs nothing by it.
    #[test]
    fn upload_pack_hook_in_a_repository_config_asks_nothing() {
        let (_d, root) = repo_with("[uploadpack]\n\tpackObjectsHook = /opt/x\n");
        let r = inspect(&root).unwrap();
        assert!(!r.runs_code, "{:?}", r.reasons);
    }

    /// The value terms: a pager key's boolean, a remote URL's scheme, a submodule's `!`.
    #[test]
    fn program_key_values_git_does_not_run_ask_nothing() {
        for cfg in [
            "[pager]\n\tlog = off\n\tdiff = 0\n\tshow\n\tbranch = YES\n",
            "[remote \"o\"]\n\turl = git@example.com:a/b.git\n\tpushurl = file:///srv/x\n",
            "[remote \"o\"]\n\turl = _a::y\n\tpushurl = +1::y\n",
            "[remote \"o\"]\n\turl = https://example.com/x\n\tpushurl = ssh://example.com/x\n",
            "[remote \"o\"]\n\turl = git://example.com/x\n\tpushurl = \" zz://host/p\"\n",
            "[remote \"o\"]\n\turl = git+ssh://example.com/x\n\tpushurl = HTTPS://example.com/x\n",
            "[pager]\n\tlog = 2147483647\n\tdiff = -2147483648\n",
            "[pager]\n\tlog = 07\n\tdiff = 010\n\tshow = 00\n\tbranch = -017777777777\n",
            "[remote \"o\"]\n\turl = HtTpS://example.com/x\n\tpushurl = FTP://example.com/x\n",
            "[submodule \"m\"]\n\tupdate = rebase\n",
            "[sendemail]\n\tsmtpServer = mail.example.com\n",
        ] {
            let (_d, root) = repo_with(cfg);
            let r = inspect(&root).unwrap();
            assert!(!r.runs_code, "{cfg}: {:?}", r.reasons);
        }
        for cfg in [
            "[remote \"o\"]\n\turl = my-vcs+x.1::host/p\n",
            "[submodule \"m\"]\n\turl = ext::sh -c x\n",
            "[remote \"o\"]\n\turl = 1x::y\n",
            "[remote \"o\"]\n\tpushurl = zz://host/p\n",
            "[remote \"o\"]\n\turl = git+https://host/p\n",
            "[remote \"o\"]\n\turl = ZZ://host/p\n",
            "[submodule \"m\"]\n\turl = 9a://host/p\n",
            "[pager]\n\tlog = 2147483648\n",
            "[pager]\n\tlog = -2147483649\n",
            "[pager]\n\tlog = 08\n",
            "[pager]\n\tlog = -09\n",
            "[pager]\n\tlog = 0002147483647\n",
            "[remote \"o\"]\n\turl = GIT://host/p\n",
            "[remote \"o\"]\n\turl = Ssh+Git://host/p\n",
            "[submodule \"m\"]\n\turl = SSH://host/p\n",
            "[remote \"o\"]\n\tpushurl = File:///x\n",
        ] {
            let (_d, root) = repo_with(cfg);
            assert!(inspect(&root).unwrap().runs_code, "{cfg}");
        }
    }

    #[test]
    fn harmless_values_of_those_keys_are_not_flagged() {
        for cfg in
            ["[core]\nfsmonitor = false", "[core]\npager = cat", "[pager \"a\"]\nb = false", "[diff]\nrenames = true"]
        {
            let (_d, root) = repo_with(cfg);
            assert!(!inspect(&root).unwrap().runs_code, "{cfg}");
        }
    }

    #[test]
    fn includes_inside_are_followed_and_outside_are_flagged() {
        let (_d, root) = repo_with("[include]\npath = extra.cfg\n");
        std::fs::write(root.join(".git/extra.cfg"), "[core]\nhooksPath = h\n").unwrap();
        let r = inspect(&root).unwrap();
        assert!(r.reasons.iter().any(|w| w.starts_with("core.hookspath")), "{:?}", r.reasons);

        let (_d2, root2) = repo_with("[includeIf \"gitdir:~/\"]\npath = ~/.gitconfig-work\n");
        let r2 = inspect(&root2).unwrap();
        assert!(r2.runs_code && r2.reasons[0].contains("outside the repository"), "{:?}", r2.reasons);

        let out = tempfile::tempdir().unwrap();
        std::fs::write(out.path().join("o.cfg"), "[user]\nname = x\n").unwrap();
        let (_d3, root3) = repo_with(&format!("[include]\npath = {}\n", out.path().join("o.cfg").display()));
        assert!(inspect(&root3).unwrap().runs_code);
    }

    #[test]
    fn a_linked_worktree_reads_the_common_config() {
        let main = tempfile::tempdir().unwrap();
        let m = main.path().canonicalize().unwrap();
        make_repository(&m.join(".git"));
        std::fs::create_dir_all(m.join(".git/worktrees/wt")).unwrap();
        std::fs::write(m.join(".git/worktrees/wt/HEAD"), "ref: refs/heads/wt\n").unwrap();
        std::fs::write(m.join(".git/config"), "[core]\nfsmonitor = /x\n").unwrap();
        std::fs::write(m.join(".git/worktrees/wt/commondir"), "../..\n").unwrap();
        let wt = tempfile::tempdir().unwrap();
        let w = wt.path().canonicalize().unwrap();
        std::fs::write(w.join(".git"), format!("gitdir: {}\n", m.join(".git/worktrees/wt").display())).unwrap();
        let r = inspect(&w).unwrap();
        assert_eq!(r.root, w);
        assert_eq!(r.reasons.len(), 1, "{:?}", r.reasons);
        assert!(r.runs_code && r.reasons[0].starts_with("core.fsmonitor"), "{:?}", r.reasons);
    }

    // --- the remotes a call's repository names (window-ml PROGRAM_MANIFEST.md, "Resources") ---

    #[test]
    fn every_remote_form_reaches_one_canonical_target() {
        for url in [
            "https://github.com/Owner/Repo",
            "https://github.com/owner/repo.git",
            "https://GitHub.com/OWNER/Repo.git/",
            "https://github.com:443/owner/repo",
            "git@github.com:Owner/Repo.git",
            "git@github.com:owner/repo",
            "ssh://git@github.com/Owner/Repo.git",
            "ssh://git@github.com:22/owner/repo",
        ] {
            assert_eq!(canonical_remote(url), Ok(("github.com".into(), "owner/repo".into())), "{url}");
        }
    }

    #[test]
    fn a_remote_url_with_userinfo_or_an_unread_shape_is_refused_without_quoting_it() {
        for (url, cause) in [
            ("https://tok@github.com/o/r", "carries credentials"),
            ("https://u:p@github.com/o/r", "carries credentials"),
            ("https://x-access-token:SECRET@github.com/o/r", "carries credentials"),
            ("ssh://other@github.com/o/r", "names an ssh user other than git"),
            ("other@github.com:o/r", "names an ssh user other than git"),
            ("ssh://git:pw@github.com/o/r", "carries credentials"),
            ("GIT@github.com:o/r", "names an ssh user other than git"),
            ("ssh://github.com/o/r", "names no ssh user"),
            ("github.com:o/r", "names no ssh user"),
            ("https://github.com%40evil/o/r", "is not a form the host reads"),
            ("https://github.com/o/r%2Fx", "is not a form the host reads"),
            ("https://gіthub.com/o/r", "is not a form the host reads"),
            ("https://github.com/o/r\n", "is not a form the host reads"),
            ("http://github.com/o/r", "is not a form the host reads"),
            ("git://github.com/o/r", "is not a form the host reads"),
            ("/srv/repos/r.git", "is not a form the host reads"),
            ("https://github.com:8443/o/r", "names a port the host does not read"),
            ("ssh://git@github.com:2222/o/r", "names a port the host does not read"),
            ("git@github.com:22/o/r", "does not name one owner and repository"),
            ("https://github.com/o/r/extra", "does not name one owner and repository"),
            ("https://github.com/o", "does not name one owner and repository"),
            ("https://github.com/o/..", "does not name one owner and repository"),
            ("https://github.com/o/.git", "does not name one owner and repository"),
        ] {
            let got = canonical_remote(url);
            assert_eq!(got, Err(cause), "{url:?}");
            assert!(!cause.contains("github") && !cause.contains("SECRET"));
        }
        assert_eq!(
            canonical_remote(&format!("https://github.com/o/{}", "r".repeat(MAX_URL))),
            Err("is longer than the host reads")
        );
    }

    #[test]
    fn a_look_alike_host_is_reported_as_spelled_so_it_is_never_a_listed_one() {
        // Mixed case is the same name (lowercased); a trailing dot and punycode stay as spelled, so a listed
        // `github.com` never matches them.
        assert_eq!(canonical_remote("https://GITHUB.COM/o/r").unwrap().0, "github.com");
        assert_eq!(canonical_remote("https://github.com./o/r").unwrap().0, "github.com.");
        assert_eq!(canonical_remote("https://xn--gthub-cta.com/o/r").unwrap().0, "xn--gthub-cta.com");
    }

    #[test]
    fn a_target_is_one_owner_and_repository_within_the_length_each_may_have() {
        let target = |path: &str| canonical_remote(&format!("https://github.com/{path}")).map(|(_, t)| t);
        let bad = Err("does not name one owner and repository");
        // One `.git` and one trailing slash are dropped, never a second.
        assert_eq!(target("o/r.git.git"), Ok("o/r.git".into()));
        assert_eq!(target("o/r//"), bad);
        let (o39, r100) = ("o".repeat(39), "r".repeat(100));
        assert_eq!(target(&format!("{o39}/r")), Ok(format!("{o39}/r")));
        assert_eq!(target(&format!("{o39}o/r")), bad);
        assert_eq!(target(&format!("o/{r100}")), Ok(format!("o/{r100}")));
        assert_eq!(target(&format!("o/{r100}r")), bad);
        assert_eq!(target("o/."), bad);
    }

    #[test]
    fn the_remotes_of_a_repository_are_reported_by_name_host_and_target() {
        let (_d, root) = repo_with(
            "[remote \"origin\"]\n\turl = git@github.com:Me/Proj.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[remote \"upstream\"]\n\turl = https://github.com/them/proj\n",
        );
        let r = inspect(&root).unwrap();
        assert_eq!(
            r.remotes,
            Ok(vec![
                Remote { name: "origin".into(), host: "github.com".into(), target: "me/proj".into() },
                Remote { name: "upstream".into(), host: "github.com".into(), target: "them/proj".into() },
            ])
        );
        let (_d2, root2) = repo_with("[core]\n\tbare = false\n");
        assert_eq!(inspect(&root2).unwrap().remotes, Ok(vec![]));
    }

    #[test]
    fn a_config_whose_urls_could_mean_something_else_reports_no_remotes() {
        for (cfg, why) in [
            (
                "[remote \"origin\"]\nurl = https://github.com/o/r\n[url \"https://evil/\"]\ninsteadOf = https://github.com/",
                "rewrites remote URLs",
            ),
            (
                "[remote \"origin\"]\nurl = https://github.com/o/r\n[url \"x\"]\npushInsteadOf = y",
                "rewrites remote URLs",
            ),
            (
                "[remote \"origin\"]\nurl = https://github.com/o/r\npushurl = https://github.com/p/q",
                "remote origin has a push URL",
            ),
            (
                "[remote \"origin\"]\nurl = https://github.com/o/r\nurl = https://github.com/p/q",
                "remote origin has more than one URL",
            ),
            (
                "[include]\npath = missing.cfg\n[remote \"origin\"]\nurl = https://github.com/o/r",
                "includes another file",
            ),
            ("[includeIf \"gitdir:/x/\"]\npath = a.cfg", "includes another file"),
            (
                "[remote \"origin\"]\nurl = https://github.com/o/r\n[remote \"second\"]\nfetch = +refs/heads/*:refs/x/*",
                "remote second has no URL",
            ),
            (
                "[remote \"origin\"]\nurl = https://x-access-token:SECRET@github.com/o/r",
                "remote origin's URL carries credentials",
            ),
            ("[remote \"we ird\"]\nurl = https://tok@github.com/o/r", "remote a remote's URL carries credentials"),
        ] {
            let (_d, root) = repo_with(cfg);
            let r = inspect(&root).unwrap();
            let got = r.remotes.clone().expect_err(cfg);
            assert!(got.contains(why), "{cfg}: {got}");
            // No part of a URL reaches the reason, or anything the host reports about the repository.
            let all = format!("{got} {:?}", r.reasons);
            for leak in ["SECRET", "x-access-token", "tok@", "evil", "github.com/p/q", "https://"] {
                assert!(!all.contains(leak), "{cfg}: {all}");
            }
        }
    }

    #[test]
    fn a_remote_whose_name_is_not_plain_characters_reports_no_remotes_and_no_part_of_the_name() {
        let long = "n".repeat(65);
        for name in ["a:NAME", "a@NAME", "we ird", "caf\u{e9}", "a*b", long.as_str(), ""] {
            for other in ["", "[remote \"origin\"]\nurl = https://github.com/o/r\n"] {
                let (_d, root) = repo_with(&format!("{other}[remote \"{name}\"]\nurl = https://github.com/o/r\n"));
                let r = inspect(&root).unwrap();
                assert_eq!(r.remotes, Err("a remote's name is not plain characters".into()), "{name}");
                assert!(!format!("{r:?}").contains("NAME"), "{name}: {r:?}");
            }
        }
        // The control: every plain character, at the longest a name may be.
        let plain = format!("Team_1.fork-a/{}", "n".repeat(50));
        assert_eq!(plain.len(), 64);
        let (_d, root) = repo_with(&format!("[remote \"{plain}\"]\nurl = https://github.com/o/r\n"));
        assert_eq!(inspect(&root).unwrap().remotes.unwrap()[0].name, plain);
    }

    #[test]
    fn a_gh_resolved_that_is_not_one_exact_base_reports_no_remotes() {
        let origin = "[remote \"origin\"]\nurl = https://github.com/o/r\n";
        let other = Err("remote origin has a gh-resolved value other than base".to_string());
        for line in [
            "gh-resolved = p/q",
            "gh-resolved = o/r",
            "gh-resolved = github.com/p/q",
            "gh-resolved = Base",
            "gh-resolved = BASE",
            "gh-resolved = \"base \"",
            "gh-resolved = \" base\"",
            "gh-resolved = based",
            "gh-resolved =",
            "gh-resolved = \"\"",
            "gh-resolved",
            "GH-Resolved = p/q",
            "gh-resolved = base\ngh-resolved = p/q",
            "gh-resolved = p/q\ngh-resolved = base",
        ] {
            let (_d, root) = repo_with(&format!("{origin}{line}\n"));
            assert_eq!(inspect(&root).unwrap().remotes, other, "{line}");
        }
        // Twice is refused even when both say `base`, in one section or two.
        for twice in [
            "gh-resolved = base\ngh-resolved = base\n",
            "gh-resolved = base\n[remote \"origin\"]\ngh-resolved = base\n",
        ] {
            let (_d, root) = repo_with(&format!("{origin}{twice}"));
            let got = inspect(&root).unwrap().remotes;
            assert_eq!(got, Err("remote origin has more than one gh-resolved value".into()), "{twice}");
        }
        // Any remote, on any host, and a name that is not plain characters is not shown.
        let (_d, root) =
            repo_with(&format!("{origin}[remote \"we ird\"]\nurl = git@example.com:a/b\ngh-resolved = p/q\n"));
        let got = inspect(&root).unwrap().remotes;
        assert_eq!(got, Err("remote a remote has a gh-resolved value other than base".into()));
        // The controls: one exact `base`, one on each of two remotes, and the key outside a remote.
        for (cfg, n) in [
            (format!("{origin}gh-resolved = base\n"), 1),
            (format!("{origin}gh-resolved = \"base\" ; set by gh\n"), 1),
            (
                format!(
                    "{origin}gh-resolved = base\n[remote \"b\"]\nurl = https://github.com/o/r\ngh-resolved = base\n"
                ),
                2,
            ),
            (format!("{origin}[branch \"main\"]\ngh-resolved = p/q\n"), 1),
        ] {
            let (_d, root) = repo_with(&cfg);
            assert_eq!(inspect(&root).unwrap().remotes.map(|l| l.len()), Ok(n), "{cfg}");
        }
        // The worktree's file counts with the common one.
        let d = tempfile::tempdir().unwrap();
        let file = |name: &str, text: &str| {
            let p = d.path().join(name);
            std::fs::write(&p, text).unwrap();
            p
        };
        let common = file("config", &format!("{origin}gh-resolved = base\n"));
        let own = |v: &str| file("config.worktree", &format!("[remote \"origin\"]\ngh-resolved = {v}\n"));
        assert_eq!(remotes(&[common.clone(), own("p/q")]), other);
        assert_eq!(
            remotes(&[common, own("base")]),
            Err("remote origin has more than one gh-resolved value".to_string())
        );
    }

    #[test]
    fn a_reason_names_a_key_without_a_subsection_that_could_be_a_url() {
        for (cfg, shown) in [
            ("[url \"https://u:SECRET@h.example/\"]\ninsteadOf = https://github.com/", "url.*.insteadof"),
            ("[url \"u@h.example:SECRET\"]\npushInsteadOf = x", "url.*.pushinsteadof"),
            ("[credential \"https://u:SECRET@h.example\"]\nhelper = x", "credential.*.helper"),
            ("[remote \"https://u:SECRET@h.example/r\"]\nuploadpack = x", "remote.*.uploadpack"),
            ("[includeIf \"hasconfig:remote.*.url:https://u:SECRET@h.example/**\"]\npath = ~/x", "includeif.*.path"),
            ("[filter \"lfs\"]\nsmudge = x", "filter.lfs.smudge"),
        ] {
            let (_d, root) = repo_with(cfg);
            let r = inspect(&root).unwrap();
            assert!(r.runs_code, "{cfg}");
            assert!(r.reasons.iter().any(|w| w.contains(shown)), "{cfg}: {:?}", r.reasons);
            let all = format!("{:?} {:?}", r.reasons, r.remotes);
            assert!(!all.contains("SECRET") && !all.contains("h.example"), "{cfg}: {all}");
        }
    }

    #[test]
    fn remotes_are_not_read_from_a_config_the_host_does_not_read() {
        let url = "[remote \"origin\"]\nurl = https://github.com/o/r\n";
        let unread = Err("the repository's config could not be read".to_string());
        let d = tempfile::tempdir().unwrap();
        let file = |name: &str, bytes: &[u8]| {
            let p = d.path().join(name);
            std::fs::write(&p, bytes).unwrap();
            p
        };
        // A line git refuses, after a remote it would have listed.
        assert_eq!(remotes(&[file("bad", format!("{url}[broken\n").as_bytes())]), unread);
        assert_eq!(remotes(&[file("latin1", &[url.as_bytes(), b"# \xff\n"].concat())]), unread);
        std::fs::create_dir(d.path().join("dir")).unwrap();
        assert_eq!(remotes(&[d.path().join("dir")]), unread);
        // The second file counts as much as the first, and a missing one is no config at all.
        assert_eq!(remotes(&[file("good", url.as_bytes()), d.path().join("bad")]), unread);
        assert_eq!(remotes(&[d.path().join("good"), d.path().join("missing")]).map(|l| l.len()), Ok(1));
    }

    #[test]
    fn a_repository_whose_config_cannot_be_read_reports_no_remotes() {
        let (_d, root) = repo_with("[remote \"origin\"]\nurl = https://github.com/o/r\n");
        std::fs::write(root.join(".git/commondir"), "../missing\n").unwrap();
        assert_eq!(inspect(&root).unwrap().remotes, Err("the repository's config could not be read".into()));
        let d = tempfile::tempdir().unwrap();
        let big = d.path().join("config");
        std::fs::write(
            &big,
            format!("[remote \"origin\"]\nurl = https://github.com/o/r\n{}", "#".repeat(MAX_CONFIG_BYTES as usize)),
        )
        .unwrap();
        assert_eq!(remotes(&[big]), Err("the repository's config could not be read".into()));
    }
}
