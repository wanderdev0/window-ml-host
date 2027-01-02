//! session.rs — one native messaging connection: the calls of docs/PROTOCOL.md and the state between them. A `spawn`
//! only RESOLVES facts and parks the call; only an explicit `start` (or a `pipe` naming it) for its id runs it. The
//! host never decides.

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{Notify, mpsc};

use crate::credential::{self, Grant};
use crate::env::{self, CallEnv, EnvError, NoSecrets, SecretStore};
use crate::facts;
use crate::framing::{self, FrameError, MAX_OUT};
use crate::fsx;
use crate::gitconfig;
use crate::gitfacts::Git;
use crate::glob;
use crate::grant;
use crate::held;
use crate::hide_list::{self, Effect};
use crate::kept::{self, Kept};
use crate::listed;
use crate::mounts::{self, Basis, Mount, Refusal, Splice, Stored};
use crate::owners::{self, Entry, Ledger};
use crate::procs;
use crate::put::{self, Staged};
use crate::runner::{self, Limits, Meter, Outcome, Prepared};
use crate::sandbox::{self, Availability, Envelope, ExecScope, Plan, WriteScope};
use crate::snapshot_report::CallSnapshot;
use crate::store::{Live, Lives, MAX_READ, Store};
use crate::tilde;
use crate::tripwire::{self, Snapshot};
use crate::walk;

/// The protocol version `hello` reports.
pub const PROTOCOL: u32 = 1;
/// How long a spawned call waits for its `start` (the person may be reading the card).
pub const PENDING_TTL: Duration = Duration::from_secs(30 * 60);
/// At most this many calls wait for a verdict at once.
pub const MAX_PENDING: usize = 256;
/// At most this many calls run at once.
pub const MAX_RUNNING: usize = 32;
/// At most this many stages in one `pipe`.
pub const MAX_PIPE_STAGES: usize = 16;
/// The default and the ceiling of a `glob`'s matches.
pub const DEFAULT_GLOB_LIMIT: u64 = 10_000;
pub const MAX_GLOB_LIMIT: u64 = 100_000;
/// The default and the ceiling of a call's time limit.
pub const DEFAULT_TIMEOUT_MS: u64 = 120_000;
pub const MAX_TIMEOUT_MS: u64 = 3_600_000;
/// The default and the ceiling of the bytes kept per stream.
pub const DEFAULT_OUTPUT_CAP: u64 = 64 << 20;
pub const MAX_OUTPUT_CAP: u64 = 1 << 30;
/// The default memory bound of a call (its physical footprint, children included), the person's default ceiling, and
/// the floor no bound goes below.
pub const DEFAULT_MEMORY_BOUND: u64 = 4 << 30;
pub const DEFAULT_MEMORY_MAX: u64 = 16 << 30;
pub const MIN_MEMORY_BOUND: u64 = 16 << 20;
/// The default and the ceiling of how long an orphan outlives its owner.
pub const DEFAULT_ORPHAN_TIMEOUT_MS: u64 = 10 * 60_000;
pub const MAX_ORPHAN_TIMEOUT_MS: u64 = 24 * 3_600_000;
/// The most bytes of the `owner` a spawn names, as JSON.
pub const MAX_OWNER_BYTES: usize = 1024;
/// PATH directories added after the host's own when `configure` names none: where package managers put programs,
/// which Chrome's launchd environment usually lacks.
const EXTRA_PATH: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// A protocol error: its code (docs/PROTOCOL.md, "Error codes") and a message for a person.
#[derive(Debug)]
pub struct Fail(pub &'static str, pub String);

fn fail<T>(code: &'static str, msg: impl Into<String>) -> Result<T, Fail> {
    Err(Fail(code, msg.into()))
}

/// The session's settings, from `configure`.
#[derive(Clone)]
struct Config {
    roots: Vec<PathBuf>,
    sandbox: bool,
    path: Vec<PathBuf>,
    timeout_ms: u64,
    output_cap: u64,
    memory_bound: u64,
    /// The person's ceiling: a call's `memoryBound` may be lowered or raised up to this.
    memory_max: u64,
    owner_loss: OwnerLoss,
}

/// What happens to a running call when the port closes (its owner is gone).
#[derive(Clone, Copy, Debug, PartialEq)]
enum OwnerLoss {
    /// The default: the group is killed.
    Kill,
    /// Parked on the orphan list for this many milliseconds, then killed anyway.
    Orphan(u64),
}

impl OwnerLoss {
    fn parse(v: Option<&Value>, timeout: Option<u64>, default: OwnerLoss) -> Result<OwnerLoss, Fail> {
        let ms = timeout.unwrap_or(DEFAULT_ORPHAN_TIMEOUT_MS).clamp(1, MAX_ORPHAN_TIMEOUT_MS);
        match v.map(|v| v.as_str()) {
            None => Ok(match (default, timeout) {
                (OwnerLoss::Orphan(_), Some(_)) => OwnerLoss::Orphan(ms),
                _ => default,
            }),
            Some(Some("kill")) => Ok(OwnerLoss::Kill),
            Some(Some("orphan")) => Ok(OwnerLoss::Orphan(ms)),
            Some(_) => fail("BadRequest", "onOwnerLoss is \"kill\" or \"orphan\""),
        }
    }

    fn json(self) -> Value {
        match self {
            OwnerLoss::Kill => json!({ "policy": "kill" }),
            OwnerLoss::Orphan(ms) => json!({ "policy": "orphan", "timeoutMs": ms }),
        }
    }
}

/// What `map_files` did: the mappings as the facts list them, the uploads folder, and the mount `files` named.
type FilesMapped = (Vec<Value>, Option<PathBuf>, Option<Arc<Mount>>);

/// A spawned call waiting for its verdict.
struct Pending {
    created: Instant,
    program: PathBuf,
    argv: Vec<String>,
    cwd: PathBuf,
    env: CallEnv,
    timeout_ms: u64,
    sandboxed: bool,
    /// Secret-flagged paths the call names: the sandbox lets the call read exactly these.
    named_secrets: Vec<PathBuf>,
    /// Each hashed path argument and the hash its fact reported: `start` hashes it again and refuses on a change.
    pins: Vec<(PathBuf, Option<String>)>,
    /// Who the call is for, as the extension named it (`{ session, run, step }`): opaque to the host.
    owner: Value,
    memory_bound: u64,
    owner_loss: OwnerLoss,
    /// The worker's narrowing envelope from `start`/`pipe`; `None` means today's floor.
    envelope: Option<Envelope>,
    /// The credential the host injects at launch (src/credential.rs), when the spawn asked for one and it was honoured.
    credential: Option<Grant>,
    /// The config it was judged against (a reconfigure drops pending calls, so this is the current one).
    config: Config,
    /// The repository the call acts in, which `start` snapshots (H13); `None` outside one.
    repo: Option<gitconfig::RepoConfig>,
    /// The person's hiding rules, resolved at spawn (PROTOCOL.md, "The hide list"); empty unsandboxed.
    hides: sandbox::Hides,
    /// The uploads folder `files` named, which the snapshot lists though git ignores it (H11).
    uploads: Option<PathBuf>,
    /// The mount `files` named, whose session folder `done` lists (H14).
    files_mount: Option<Arc<Mount>>,
}

/// A call's first snapshot (H13), shared by a pipe's stages; `Err` is a null diff's reason.
type CallSnap = Arc<Mutex<Result<CallSnapshot, String>>>;

/// A running call: the owner table's row.
struct Call {
    entry: Entry,
    cancel: Arc<Notify>,
    meter: Arc<Meter>,
    owner_loss: OwnerLoss,
    /// The call's streams as they are written, for `peek`; `None` for a registered group, whose output is not ours.
    lives: Option<Arc<Lives>>,
}

struct State {
    config: Option<Config>,
    pending: HashMap<String, Pending>,
    /// Puts waiting for their bytes or their commit. They share `pending`'s TTL, `MAX_PENDING` and id counter, and
    /// each deletes its temp file when it is dropped from here.
    puts: HashMap<String, Staged>,
    /// The chat sessions' mounts (src/mounts.rs), and their stores waiting for bytes or a commit, which share the
    /// puts' TTL, limit and `write`.
    mounts: HashMap<String, Arc<Mount>>,
    stores: HashMap<String, Stored>,
    running: HashMap<String, Call>,
    next_id: u64,
    /// Whether this host's warden has been started (on the first call that runs).
    warden: bool,
    /// The port has closed: the ledger now holds only the orphans, and a call that still starts is killed at once.
    closed: bool,
    /// What the hides held ([`held`]): each root-top file a call started under held, by (device, inode), and not
    /// released since, held in the later calls under whatever root-top name it has then; and each target a hidden
    /// symlink reached, held while its hide stands (docs/SANDBOX.md, "Limits, said plainly"). Read from the record at
    /// the start, written back after each call, so it outlives this host process; in memory only when it is not kept.
    /// A file is forgotten only by a `show` that releases it or with its root: a reused inode number over-holds.
    held: held::Memory,
    given: Given,
}

/// What one call's sandbox means for the session's memory (`State::held`): the root-top files, by device and inode,
/// it is held from, those a `show` released for it, and what its hide list did to the hidden links' targets.
#[derive(Default)]
struct Recall {
    held: Vec<held::File>,
    shown: sandbox::Earlier,
    links: Option<held::LinkRecall>,
}

/// What a call may write of the roots and which `.git/worktrees` it holds, for its row in the owner table
/// ([`owners::Entry::may_fill`]).
#[derive(Default)]
struct Footing {
    writes: Vec<PathBuf>,
    worktrees: Vec<(PathBuf, String)>,
    /// The roots it runs alone on ([`owners::Entry::alone`]).
    alone: Vec<PathBuf>,
    /// The folder it removes ([`owners::Entry::removing`]).
    removing: Option<fsx::DirId>,
}

const REMOVE_RUNS: &str = "a git worktree remove is running in this folder: try again when it has ended";

/// Whether the call may write in its roots.
fn writes(p: &Pending) -> bool {
    p.envelope.is_none_or(|e| e.write != WriteScope::None)
}

/// How long a `git worktree add` waits for another one to make an entry of the same name, and how often it looks.
const ENTRY_WAIT: Duration = Duration::from_secs(10);
const ENTRY_LOOK: Duration = Duration::from_millis(10);

/// The entries this host has given to calls (src/grant.rs), each with whether its call is still to make it or running.
/// Emptied when the last such call ends: a call's report leaves out what others were given while it ran.
type Given = HashMap<PathBuf, bool>;

/// The entry git makes for `folder` now, unless a call this host gave it to is still to make it.
fn free_entry(given: &Given, worktrees: &Path, folder: &Path) -> Option<PathBuf> {
    let entry = grant::entry_path(worktrees, folder, |p| p.symlink_metadata().is_ok());
    (given.get(&entry) != Some(&true)).then_some(entry)
}

/// A started call as `launch` hands it back: the process, the next stage's stdin when its stdout is piped on (or the
/// error that stopped it being handed on), its `unappliedShows`, its recall and its footing.
type Launched = (runner::Running, Option<Result<Stdio, Fail>>, Value, Recall, Footing);

/// Folds recalls into a session's memory, held winning: every file any of them held is remembered, and a file is
/// forgotten only if one of them showed it and none held it. Each recall's links fold in after ([`held::Memory::apply_links`]).
fn apply_recalls(memory: &mut held::Memory, recalls: &[Recall]) {
    let held: sandbox::Earlier = recalls.iter().flat_map(|r| r.held.iter().map(|f| (f.dev, f.ino))).collect();
    memory
        .files
        .retain(|f| held.contains(&(f.dev, f.ino)) || !recalls.iter().any(|r| r.shown.contains(&(f.dev, f.ino))));
    memory.files.extend(recalls.iter().flat_map(|r| r.held.iter().cloned()));
    for l in recalls.iter().filter_map(|r| r.links.as_ref()) {
        memory.apply_links(l);
    }
    memory.normalize();
}

impl State {
    /// Drops what waited past its TTL: pending spawns, and puts (whose temp files go with them).
    fn sweep(&mut self) {
        self.pending.retain(|_, p| p.created.elapsed() < PENDING_TTL);
        self.puts.retain(|_, p| p.created.elapsed() < PENDING_TTL);
        self.stores.retain(|_, p| p.staged.created.elapsed() < PENDING_TTL);
    }

    fn entries(&self) -> Vec<Entry> {
        self.running.values().map(|c| c.entry.clone()).collect()
    }
}

/// Reads one variable of the host's own environment.
pub type HostEnv = dyn Fn(&str) -> Option<String> + Send + Sync;

/// What a session needs from its surroundings; tests substitute the store's base and the host environment.
pub struct Host {
    pub sandbox: Availability,
    pub secrets: Box<dyn SecretStore>,
    pub store: Arc<Store>,
    /// The host's own environment, read for the scrubbed base and the default PATH.
    pub host_env: Box<HostEnv>,
    /// The owner table's ledger directory ([`owners`]); `None` keeps the table in memory only.
    pub owners_dir: Option<PathBuf>,
    /// The directory of the record of what the hides held ([`held`]); `None` keeps it in memory only.
    pub held_dir: Option<PathBuf>,
    /// The program started as this host's warden (`wmlhost warden …`): it reaps the calls of a host that was killed
    /// outright. `None` starts none.
    pub warden: Option<PathBuf>,
    /// Where the session's calls come from, and what that bounds.
    pub transport: Transport,
    /// The host process's own `HOME`, read once: what a leading `~` in argv or `cwd` expands to ([`tilde`]). Unset,
    /// empty or relative counts as absent when it is used.
    pub home: Option<PathBuf>,
}

/// Where a session's calls come from. Over native messaging the extension is the person's own and `configure` sets
/// the roots; over the hub (src/hub/) the caller is a remote principal, and the person at this machine set the ceiling.
#[derive(Clone, Debug, Default)]
pub enum Transport {
    #[default]
    Native,
    Hub {
        /// `hub-roots`: what a `configure` may narrow within. `None` (no file) or empty refuses every `configure`.
        roots: Option<Vec<PathBuf>>,
        /// how many principals `hub-callers` lists, for `hello`
        callers: usize,
        /// Epoch ms the account's revocation list is fresh from (its version, or when a revoker was first seen and
        /// no list has come yet); 0 while no revoker has been seen, so nothing can go stale. The hub loop updates it.
        revocations_since: Arc<std::sync::atomic::AtomicU64>,
        /// whether this caller is granted the key to its session events (its leaf holds `view`): without it, `done`
        /// is published to nobody, and `hello` says so before the first `spawn`
        events: bool,
    },
}

impl Host {
    /// The production host: the real sandbox probe, the system temp dir, the process environment, no secrets.
    pub fn from_system() -> std::io::Result<Host> {
        Ok(Host {
            sandbox: sandbox::probe(),
            secrets: Box::new(NoSecrets),
            store: Arc::new(Store::create(&std::env::temp_dir())?),
            host_env: Box::new(|k| std::env::var(k).ok()),
            owners_dir: Some(owners::default_dir(std::env::var("WMLHOST_STATE_DIR").ok())),
            held_dir: held::default_dir(
                std::env::var("WMLHOST_STATE_DIR").ok(),
                std::env::var("XDG_STATE_HOME").ok(),
                std::env::var_os("HOME").map(PathBuf::from),
            ),
            warden: std::env::current_exe().ok(),
            transport: Transport::Native,
            home: std::env::var_os("HOME").map(PathBuf::from),
        })
    }
}

struct Session {
    host: Host,
    state: Mutex<State>,
    tx: mpsc::UnboundedSender<Value>,
    ledger: Option<Ledger>,
    /// The record of what the hides held, where it is kept; else why not (`None` with no directory).
    held: Result<held::Store, Option<held::Unkept>>,
}

/// Serves one session until the input ends or breaks the framing, then deals with every running call by its owner-loss
/// policy (killed by default, else left on the orphan list until its deadline) and deletes the held output.
pub async fn serve<R, W>(mut input: R, mut output: W, host: Host) -> Result<(), FrameError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let mut body = serde_json::to_vec(&msg).expect("JSON values serialize");
            if body.len() > MAX_OUT {
                body = serde_json::to_vec(&too_large(&msg)).expect("JSON");
            }
            if framing::write_frame(&mut output, &body).await.is_err() {
                break;
            }
        }
    });
    let ledger = host.owners_dir.as_deref().and_then(Ledger::open);
    if let Some(dir) = &host.owners_dir {
        // Calls a host killed outright left behind, whose warden did not get to them.
        owners::sweep(dir, ledger.as_ref());
    }
    let (held, memory) = match host.held_dir.as_deref().map(held::Store::open) {
        Some(Ok((store, memory))) => (Ok(store), memory),
        Some(Err(why)) => (Err(Some(why)), held::Memory::default()),
        None => (Err(None), held::Memory::default()),
    };
    let s = Arc::new(Session {
        host,
        state: Mutex::new(State {
            config: None,
            pending: HashMap::new(),
            puts: HashMap::new(),
            mounts: HashMap::new(),
            stores: HashMap::new(),
            running: HashMap::new(),
            next_id: 1,
            warden: false,
            closed: false,
            held: memory,
            given: Given::new(),
        }),
        tx,
        ledger,
        held,
    });
    let result = loop {
        match framing::read_frame(&mut input).await {
            Ok(Some(body)) => {
                let s = s.clone();
                tokio::spawn(async move { s.handle(&body).await });
            }
            Ok(None) => break Ok(()),
            Err(e) => break Err(e),
        }
    };
    s.owner_lost();
    {
        // The connection ended: pending spawns die with the session, and so do the staged temp files.
        let mut st = s.state.lock().unwrap();
        st.pending.clear();
        st.puts.clear();
        st.stores.clear();
        st.mounts.clear();
    }
    s.host.store.cleanup();
    drop(s);
    writer.abort();
    result
}

impl Session {
    /// The port closed: every running call is killed, or kept as an orphan with a deadline its warden enforces.
    fn owner_lost(&self) {
        let mut st = self.state.lock().unwrap();
        st.closed = true;
        let now = owners::now_ms();
        let mut orphans = Vec::new();
        for c in st.running.values() {
            match c.owner_loss {
                // Its `done` goes to a closed port, so what changed among the protected names is kept for the next
                // session's `status`.
                OwnerLoss::Kill => {
                    // A registered group is not the host's child: signalled only while it is still the recorded group.
                    let killed = if c.entry.registered {
                        owners::kill_if_ours(&Entry { members: c.meter.tracked(), ..c.entry.clone() })
                    } else {
                        runner::kill_call(c.entry.pgid, &c.meter.tracked())
                    };
                    if let Some(l) = &self.ledger {
                        l.record_ended(&c.entry, owners::Cause::OwnerLost, killed);
                    }
                }
                // The members the watchdog last saw go into the ledger, so the warden still finds a descendant that
                // left the group once its parent has exited.
                OwnerLoss::Orphan(ms) => {
                    orphans.push(Entry { deadline_ms: Some(now + ms), members: c.meter.tracked(), ..c.entry.clone() })
                }
            }
        }
        if let Some(l) = &self.ledger {
            self.host.store.leave_to(orphans.iter().filter(|e| !e.registered).map(|e| e.id.clone()));
            l.write(&orphans);
        } else {
            // No ledger and no warden to keep the deadline: an orphan would outlive its owner unseen, so it goes too.
            orphans.iter().for_each(|e| {
                if e.registered {
                    owners::kill_if_ours(e);
                } else {
                    runner::kill_call(e.pgid, &e.members);
                }
            });
        }
    }

    fn send(&self, v: Value) {
        let _ = self.tx.send(v);
    }

    async fn handle(self: &Arc<Self>, body: &[u8]) {
        let msg: Value = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => return self.send(error_msg(Value::Null, "BadRequest", &format!("not JSON: {e}"))),
        };
        let seq = msg.get("seq").filter(|v| v.is_i64() || v.is_u64()).cloned();
        let (Some(seq), Some(call)) = (seq, msg.get("call").and_then(Value::as_str)) else {
            return self.send(error_msg(Value::Null, "BadRequest", "a call has a numeric seq and a string call"));
        };
        let empty = Map::new();
        let args = match msg.get("args") {
            None => &empty,
            Some(Value::Object(o)) => o,
            Some(_) => return self.send(error_msg(seq, "BadRequest", "args is an object")),
        };
        let answer = match call {
            "hello" => Ok(self.hello()),
            "configure" => self.configure(args),
            "spawn" => self.spawn(args),
            "start" => match self.start(&seq, args).await {
                Ok(()) => return,
                Err(f) => Err(f),
            },
            "pipe" => match self.pipe(&seq, args).await {
                Ok(()) => return,
                Err(f) => Err(f),
            },
            "glob" => self.glob(args).await,
            "discard" => self.discard(args),
            "cancel" => self.cancel(args),
            "peek" => self.peek(args),
            "read" => self.read(args),
            "release" => self.release(args),
            "status" => Ok(self.status()),
            // A remote principal registering a group on this machine would hold a kill over any process of this
            // user, through owner loss and the memory bound: refused before its arguments are read.
            "register" | "put" | "write" | "commit" | "mount" | "unmount" | "stat" | "list" | "fetch" | "store"
            | "remove" | "rename"
                if matches!(self.host.transport, Transport::Hub { .. }) =>
            {
                // Likewise a remote principal writing files on this machine, or reading a chat session's folders:
                // the window.ml side refuses first, and a hub-relayed caller never gets this far.
                let message = match call {
                    "register" => {
                        "register is not offered over the hub: only a connection on this machine may declare its processes"
                    }
                    "put" | "write" | "commit" => {
                        "put is not offered over the hub: only a connection on this machine may write its files"
                    }
                    _ => "mounts are not offered over the hub: only a connection on this machine may mount its folders",
                };
                return self.send(
                    json!({ "seq": seq, "error": { "code": "Refused", "reason": "scope", "message": message } }),
                );
            }
            "register" => self.register_group(args),
            "put" => self.put(args),
            "write" => self.write(args),
            "mount" => self.mount(args),
            "unmount" => self.unmount(args),
            "stat" => self.stat(args),
            "list" => self.list(args),
            "fetch" | "store" | "commit" => {
                let r = match call {
                    "fetch" => self.fetch(args),
                    "store" => self.store(args),
                    _ => self.commit(args),
                };
                match r {
                    Ok(v) => Ok(v),
                    Err(Refusal::Fail(f)) => Err(f),
                    Err(Refusal::TooBig { message, size, cap }) => {
                        let error = json!({ "code": "EFBIG", "message": message, "size": size, "cap": cap });
                        return self.send(json!({ "seq": seq, "error": error }));
                    }
                }
            }
            "remove" => self.remove(args),
            "rename" => self.rename(args),
            "owner" => self.owner_of(args),
            other => fail("BadRequest", format!("unknown call {other:?}")),
        };
        match answer {
            Ok(v) => self.send(json!({ "seq": seq, "value": v })),
            Err(Fail(code, m)) => self.send(error_msg(seq, code, &m)),
        }
    }

    fn hello(&self) -> Value {
        let sb = &self.host.sandbox;
        let mut sandbox = json!({ "kind": sb.kind.map(|k| k.name()), "available": sb.available });
        if let Some(r) = &sb.reason {
            sandbox["reason"] = json!(r);
        }
        sandbox["landlockAbi"] = json!(sb.landlock_abi);
        let mut v = json!({
            "host": "window-ml-host",
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": PROTOCOL,
            "platform": std::env::consts::OS,
            "sandbox": sandbox,
            "modes": ["host"],
            "peek": true,
            "tilde": true,
            // The credential providers a spawn may name: none where the sandbox cannot hold the profile (Linux without
            // Landlock), and none over the hub. The worker's only gate.
            "credentials": if self.host.sandbox.holds_credentials() && matches!(self.host.transport, Transport::Native) {
                credential::PROVIDERS.iter().map(|p| p.name).collect::<Vec<_>>()
            } else {
                vec![]
            },
            // The grants `start` takes (src/grant.rs): none where the sandbox cannot hold a call to git alone (Linux
            // without Landlock), and none over the hub.
            "grants": if self.offers_grants() { json!([grant::KIND]) } else { json!([]) },
            // Over the hub `put` is refused, so it is not offered: the file would land on another machine.
            "put": if matches!(self.host.transport, Transport::Hub { .. }) { Value::Null } else { json!({ "max": put::MAX_PUT }) },
            // The mount calls (src/mounts.rs), refused over the hub like `put`.
            "mounts": matches!(self.host.transport, Transport::Native),
            // `mount`'s `create` and the session folder's one shape, `window-ml-files/<name>` (FILE_ATTACHMENTS.md
            // H16): a mount's, so native-only.
            "sessionFolders": matches!(self.host.transport, Transport::Native),
            // H14: `done` and `mount`'s answer carry the session folder's `listing`.
            "listing": matches!(self.host.transport, Transport::Native),
            // `dev`, `ino` and `mtimeNs` are decimal strings in a basis, a `list` entry and the listing: a mount's.
            "basisStrings": matches!(self.host.transport, Transport::Native),
            // A store's commit may restore bytes of the file it replaces, at or under `max` (SECRET_HANDLES.md, ruling
            // 100): a mount's, so native-only.
            "splice": if matches!(self.host.transport, Transport::Native) { json!({ "max": mounts::DIFF_CAP }) } else { Value::Null },
            // `spawn.files` maps `/files` to a mount's uploads folder (FILE_ATTACHMENTS.md H9): a mount is native-only.
            "filesArgv": matches!(self.host.transport, Transport::Native),
            // `spawn.hideList`, the person's hiding rules (PROTOCOL.md, "The hide list").
            "hideList": true,
            // Whether what the hides held outlives this host process (src/held.rs); `why` when it does not.
            "held": match &self.held {
                Ok(_) => json!({ "kept": true }),
                Err(why) => json!({ "kept": false, "why": why.map(held::Unkept::name) }),
            },
            "owners": { "ledger": self.ledger.is_some(),
                        "register": !matches!(self.host.transport, Transport::Hub { .. }) },
            "cpu": { "metric": procs::CPU_METRIC },
            "memory": { "metric": procs::metric(), "enforcer": "watchdog", "everyMs": runner::WATCH_EVERY.as_millis() as u64 },
        });
        if let Transport::Hub { roots, callers, revocations_since, events } = &self.host.transport {
            // A list older than the floor refuses every call, so a caller can see that coming, and why.
            let since = revocations_since.load(std::sync::atomic::Ordering::Relaxed);
            let age = (since > 0).then(|| owners::now_ms().saturating_sub(since));
            v["transport"] = json!("hub");
            v["hub"] = json!({ "roots": roots.as_deref().unwrap_or_default(), "callers": callers,
                               "revocationsAgeMs": age, "events": events });
        }
        v
    }

    fn offers_grants(&self) -> bool {
        self.host.sandbox.holds_credentials() && matches!(self.host.transport, Transport::Native)
    }

    /// The owner table: every running call with its owner and footprint, the orphans other host processes left, and the
    /// ended records of calls nobody heard end, each returned once, as many as fit in the frame.
    fn status(&self) -> Value {
        let st = self.state.lock().unwrap();
        let mut running: Vec<Value> = st
            .running
            .values()
            .map(|c| {
                json!({ "id": c.entry.id, "pid": c.entry.pgid, "owner": c.entry.owner,
                        "startedMs": c.entry.started_ms, "memoryBound": c.entry.memory_bound,
                        "footprint": c.meter.now.load(std::sync::atomic::Ordering::Relaxed),
                        "peakFootprint": c.meter.peak.load(std::sync::atomic::Ordering::Relaxed),
                        "cpuMs": c.meter.cpu_ms.load(std::sync::atomic::Ordering::Relaxed),
                        "kind": c.entry.kind(),
                        "onOwnerLoss": c.owner_loss.json() })
            })
            .collect();
        running.sort_by(|a, b| a["startedMs"].as_u64().cmp(&b["startedMs"].as_u64()));
        drop(st);
        let orphans = match &self.host.owners_dir {
            Some(dir) => owners::sweep(dir, self.ledger.as_ref()).orphans.iter().map(owners::orphan_json).collect(),
            None => vec![],
        };
        let mut v = json!({ "running": running, "orphans": orphans, "ended": [] });
        if let Some(dir) = &self.host.owners_dir {
            // The frame's room left after the rest, less a margin for the keys added below and the envelope.
            let budget = MAX_OUT.saturating_sub(v.to_string().len() + 4096);
            let e = owners::take_ended(dir, budget);
            v["ended"] = Value::Array(e.records);
            if e.more {
                v["endedMore"] = json!(true);
            }
            if e.dropped > 0 {
                v["endedDropped"] = json!(e.dropped);
            }
        }
        v
    }

    fn configure(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let Some(roots_in) = a.get("roots").and_then(Value::as_array) else {
            return fail("BadRequest", "roots is an array of absolute paths");
        };
        let mut roots = Vec::new();
        let mut shown = Vec::new();
        for r in roots_in {
            let Some(g) = r.as_str() else { return fail("BadRequest", "a root is a string") };
            let real = facts::resolve_root(g).map_err(|m| Fail("BadRoot", m))?;
            shown.push(json!({ "given": g, "path": real }));
            roots.push(real);
        }
        if roots.is_empty() {
            return fail("BadRoot", "at least one root");
        }
        let sandbox = opt_bool(a, "sandbox")?.unwrap_or(true);
        if let Transport::Hub { roots: ceiling, .. } = &self.host.transport {
            self.within_hub_ceiling(ceiling.as_deref(), &roots, sandbox)?;
        }
        let path = match a.get("path") {
            None => self.default_path(),
            Some(Value::Array(xs)) => {
                let dirs: Option<Vec<PathBuf>> = xs.iter().map(|x| x.as_str().map(PathBuf::from)).collect();
                dirs.ok_or_else(|| Fail("BadRequest", "path is an array of directories".into()))?
            }
            Some(_) => return fail("BadRequest", "path is an array of directories"),
        };
        let timeout_ms = opt_u64(a, "timeoutMs")?.unwrap_or(DEFAULT_TIMEOUT_MS).clamp(1, MAX_TIMEOUT_MS);
        let output_cap = opt_u64(a, "outputCap")?.unwrap_or(DEFAULT_OUTPUT_CAP).min(MAX_OUTPUT_CAP);
        let memory_max = opt_u64(a, "memoryMax")?.unwrap_or(DEFAULT_MEMORY_MAX).max(MIN_MEMORY_BOUND);
        let memory_bound =
            opt_u64(a, "memoryBound")?.unwrap_or(DEFAULT_MEMORY_BOUND).clamp(MIN_MEMORY_BOUND, memory_max);
        let owner_loss = OwnerLoss::parse(a.get("onOwnerLoss"), opt_u64(a, "orphanTimeoutMs")?, OwnerLoss::Kill)?;
        let sandboxed = sandbox && self.host.sandbox.available;
        let mut st = self.state.lock().unwrap();
        st.pending.clear();
        st.puts.clear();
        st.stores.clear();
        // A mount whose root is no longer the deepest root holding it goes: its protected names were read against that
        // root, and the roots are the ceiling it was checked against. The rest stay.
        st.mounts.retain(|_, m| put::root_of(&m.path, &roots) == Some(&m.root));
        st.mounts.values().for_each(|m| m.set_roots(&roots));
        st.config = Some(Config { roots, sandbox, path, timeout_ms, output_cap, memory_bound, memory_max, owner_loss });
        Ok(json!({ "roots": shown, "sandboxed": sandboxed, "memoryBound": memory_bound, "memoryMax": memory_max,
                   "onOwnerLoss": owner_loss.json() }))
    }

    /// A caller over the hub may only NARROW what the person at this machine granted: every root under one of
    /// `hub-roots`, and the sandbox on. Plain host mode is the person's choice, and the person is not the caller.
    fn within_hub_ceiling(&self, ceiling: Option<&[PathBuf]>, roots: &[PathBuf], sandbox: bool) -> Result<(), Fail> {
        let ceiling = ceiling.filter(|c| !c.is_empty()).ok_or_else(|| {
            Fail("NotConfigured", "this host grants no roots over the hub (`wmlhost hub roots add <dir>`)".into())
        })?;
        if let Some(wider) = roots.iter().find(|r| !facts::in_roots(r, ceiling)) {
            return fail("BadRequest", format!("root {} is not within this host's hub roots", wider.display()));
        }
        if !sandbox {
            return fail("BadRequest", "over the hub the sandbox cannot be turned off");
        }
        if !self.host.sandbox.available {
            let why = self.host.sandbox.reason.as_deref().unwrap_or("not found");
            return fail(
                "SandboxFailed",
                format!("a caller over the hub runs only sandboxed, and there is no sandbox: {why}"),
            );
        }
        Ok(())
    }

    fn default_path(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = Vec::new();
        let own = (self.host.host_env)("PATH").unwrap_or_default();
        for d in own.split(':').chain(EXTRA_PATH.iter().copied()) {
            let p = PathBuf::from(d);
            if p.is_absolute() && !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }

    fn spawn(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        no_attach(a)?;
        let config = self.state.lock().unwrap().config.clone();
        let Some(config) = config else { return fail("NotConfigured", "configure the session first") };
        let mut argv =
            string_array(a.get("argv")).ok_or_else(|| Fail("BadRequest", "argv is an array of strings".into()))?;
        if argv.is_empty() || argv.iter().any(|s| s.contains('\0')) {
            return fail("BadRequest", "argv is non-empty, with no NUL in any argument");
        }
        // A leading `~` becomes HOME here, before anything reads argv or cwd, so every later step (the cwd check,
        // `resolve_program`, `path_facts`, `repoArg`, the facts, the worker's judgement, the run) sees one string.
        let mut tilde: Vec<Value> = Vec::new();
        let home = self.host.home.as_deref();
        for (i, arg) in argv.iter_mut().enumerate() {
            tilde.extend(tilde::apply(arg, json!(i), home));
        }
        let mut cwd_arg = a.get("cwd").and_then(Value::as_str).map(String::from);
        if let Some(c) = cwd_arg.as_mut() {
            tilde.extend(tilde::apply(c, json!("cwd"), home));
        }
        // `/files` (window-ml FILE_ATTACHMENTS.md H9) becomes the uploads folder of the mount `files` names, in the
        // arguments the worker marks as paths and in the cwd, here for the same reason `~` is.
        let (files, files_dir, files_mount) = self.map_files(a, &mut argv, &mut cwd_arg)?;
        let hide_list = hide_entries(a.get("hideList"), files_dir.as_deref())?;
        match a.get("mode").and_then(Value::as_str).unwrap_or("host") {
            "host" => {}
            "container" => return fail("Unsupported", "container mode has no runner in this version"),
            m => return fail("BadRequest", format!("mode {m:?}")),
        }
        let Some(cwd_given) = cwd_arg.as_deref() else {
            return fail("BadRequest", "cwd is an absolute path");
        };
        if !Path::new(cwd_given).is_absolute() {
            return fail("BadRequest", "cwd is an absolute path");
        }
        let cwd = Path::new(cwd_given).canonicalize().ok().filter(|c| c.is_dir() && facts::in_roots(c, &config.roots));
        let Some(cwd) = cwd else {
            return fail("CwdOutsideRoots", facts::cwd_refusal(cwd_given, &config.roots));
        };
        let env = match a.get("env") {
            None => CallEnv::default(),
            Some(Value::Object(o)) => env::check_call_env(o, self.host.secrets.as_ref()).map_err(|e| match e {
                EnvError::Bad(m) => Fail("BadRequest", m),
                EnvError::Refused(n) => Fail("EnvRefused", format!("{n} may not be set by a call")),
                EnvError::SecretUnavailable(n) => Fail("SecretUnavailable", format!("the host holds no secret {n:?}")),
            })?,
            Some(_) => return fail("BadRequest", "env is an object"),
        };
        let program =
            facts::resolve_program(&argv[0], &cwd, &config.path).map_err(|e| Fail("ProgramNotFound", e.to_string()))?;
        // The file that runs, when the program is macOS's launcher for another one: the launcher itself is never started.
        let runs = crate::launcher::behind(&program).transpose().map_err(|m| Fail("ProgramNotFound", m))?;
        // A credential the host injects: honoured only for its provider's program, a manifest this host pinned and a
        // sandbox that can hold the profile. Anything else is refused, never run under the ordinary profile.
        let credential = match a.get("credential") {
            None | Some(Value::Null) => None,
            Some(Value::Object(c)) => {
                let (Some(Value::String(provider)), Some(Value::String(manifest)), 2) =
                    (c.get("provider"), c.get("manifest"), c.len())
                else {
                    return fail("BadRequest", "credential is {provider, manifest}");
                };
                if matches!(self.host.transport, Transport::Hub { .. }) {
                    return fail(
                        "CredentialRefused",
                        "a credential is not offered over the hub: only a connection on this machine may send the person's token",
                    );
                }
                let in_root = facts::in_roots(&program, &config.roots);
                let grant = credential::honour(provider, manifest, &argv[0], &program, in_root)
                    .map_err(|m| Fail("CredentialRefused", m))?;
                if !(config.sandbox && self.host.sandbox.holds_credentials()) {
                    return fail(
                        "SandboxFailed",
                        "a credentialed call runs only under a sandbox that can hold its profile (macOS's, or bubblewrap with Landlock)",
                    );
                }
                Some(grant)
            }
            Some(_) => return fail("BadRequest", "credential is {provider, manifest}"),
        };
        let mut paths = self.path_facts(a.get("pathArgs"), &argv, &cwd, &config.roots)?;
        self.refuse_written_attached(a.get("pathArgs"), &paths, &files)?;
        let mut cwd_fact = json!({ "path": cwd, "inRoot": true });
        if opt_bool(a, "walkCwd")?.unwrap_or(false) {
            cwd_fact["containsSecret"] = json!(walk::contains_secret(&cwd, walk::WALK_CAP));
        }
        // The repository the call acts in: the cwd's, or the one a `-C dir` names (`repoArg`, from the manifest).
        let repo_dir = match opt_u64(a, "repoArg")? {
            None => cwd.clone(),
            Some(i) if (1..argv.len()).contains(&(i as usize)) => facts::resolve_path(&argv[i as usize], &cwd).path,
            Some(_) => return fail("BadRequest", "repoArg is the index of an argument after argv[0]"),
        };
        let mut repo = gitconfig::inspect(&repo_dir);
        // Git goes into the folders the repository's index lists too (`git status` does).
        if let Some(r) = repo.as_mut().filter(|r| !r.runs_code) {
            r.reasons = listed::find(std::slice::from_ref(&r.root)).reasons(&r.root);
            r.runs_code = !r.reasons.is_empty();
        }
        let timeout_ms = opt_u64(a, "timeoutMs")?.unwrap_or(config.timeout_ms).clamp(1, MAX_TIMEOUT_MS);
        let memory_bound =
            opt_u64(a, "memoryBound")?.unwrap_or(config.memory_bound).clamp(MIN_MEMORY_BOUND, config.memory_max);
        let owner_loss = OwnerLoss::parse(a.get("onOwnerLoss"), opt_u64(a, "orphanTimeoutMs")?, config.owner_loss)?;
        let owner = match a.get("owner") {
            None => Value::Null,
            Some(o @ Value::Object(_)) if o.to_string().len() <= MAX_OWNER_BYTES => o.clone(),
            Some(_) => return fail("BadRequest", format!("owner is an object of at most {MAX_OWNER_BYTES} bytes")),
        };
        let sandboxed = config.sandbox && self.host.sandbox.available;
        // A path the call names that a `hide` holds: the worker asks, naming the entry, and an approved call reads it.
        // An unsandboxed call applies no entry, so it names none.
        if sandboxed {
            for p in paths.iter_mut() {
                let by = ["path", "link"]
                    .iter()
                    .filter_map(|k| p.get(*k).and_then(Value::as_str))
                    .find_map(|s| hide_list::decide(&hide_list, s).filter(|e| e.effect == Effect::Hide));
                if let Some(e) = by {
                    p["hiddenBy"] = json!(e.id);
                }
            }
        }
        // A named link is named by both its paths: macOS denies a held name like `.env` on the link's own path too, so
        // a call that names `.env -> .env.example` and is approved would otherwise be refused the read.
        let named_secrets: Vec<PathBuf> = paths
            .iter()
            .filter(|p| p["secret"] == true || p.get("hiddenBy").is_some())
            .flat_map(|p| ["path", "link"].map(|k| p[k].as_str().map(PathBuf::from)))
            .flatten()
            .collect();
        let (earlier, links) = self.held_now();
        let hides = if sandboxed && !hide_list.is_empty() {
            let strict = self.host.sandbox.kind == Some(sandbox::Kind::Bwrap);
            sandbox::resolve_hides_held(hide_list, &config.roots, &named_secrets, strict, &earlier, &links)
                .map_err(|(_, m)| Fail("SandboxFailed", m))?
        } else {
            sandbox::Hides { earlier, ..sandbox::Hides::default() }
        };
        let hidden_secrets: Vec<PathBuf> = if sandboxed {
            let unheld: Vec<PathBuf> = named_secrets.iter().chain(&hides.shown).cloned().collect();
            let mut v = sandbox::root_top_secrets_with(&config.roots, &unheld, &hides.earlier);
            v.extend(hides.held.iter().cloned());
            v.sort();
            v.dedup();
            v
        } else {
            vec![]
        };
        let pins: Vec<(PathBuf, Option<String>)> = paths
            .iter()
            .filter(|p| p.get("sha256").is_some())
            .filter_map(|p| Some((PathBuf::from(p["path"].as_str()?), p["sha256"].as_str().map(String::from))))
            .collect();

        let mut st = self.state.lock().unwrap();
        st.sweep();
        if st.pending.len() + st.puts.len() + st.stores.len() >= MAX_PENDING {
            return fail("Busy", format!("{MAX_PENDING} calls already wait for a verdict"));
        }
        let id = format!("c{}", st.next_id);
        st.next_id += 1;
        let facts = json!({
            "id": id,
            "argv": argv,
            "tilde": tilde,
            "files": files,
            "program": program_fact(&program, runs.as_deref(), &config.roots),
            "cwd": cwd_fact,
            "env": { "set": env.plain.keys().chain(env.secrets.keys()).collect::<Vec<_>>(),
                     "secrets": env.secrets.values().collect::<Vec<_>>(),
                     "free": env::is_free(&env) },
            "repo": repo.as_ref().map(repo_fact),
            // No repository encloses the call, so no repository config runs code: false. null is kept for a fact
            // the host could compute nothing of (PROTOCOL.md).
            "repoConfigRunsCode": repo.as_ref().is_some_and(|r| r.runs_code),
            "paths": paths,
            "credential": credential.as_ref().map(|g| json!({ "provider": g.provider.name, "ports": g.ports,
                                                              "hosts": g.hosts, "profile": g.provider.profile,
                                                              "scopeEnforced": g.provider.scope_enforced })),
            "effects": "unknown",
            "mode": "host",
            "sandboxed": sandboxed,
            "placement": if sandboxed { "host-sandbox" } else { "host-plain" },
            // The secret-looking files at the top of each root the sandbox will hold unreadable: so a loader's EPERM
            // can be explained (name the file, which asks, or run host-plain). Empty for an unsandboxed call.
            "hiddenSecrets": hidden_secrets,
            // The shows that could not release a file a held name still reaches (PROTOCOL.md, "The hide list"): the
            // file stays held, and the call runs.
            "unappliedShows": hides.unapplied_json(),
            "memoryBound": memory_bound,
            "onOwnerLoss": owner_loss.json(),
            "owner": owner,
            "expiresInMs": PENDING_TTL.as_millis() as u64,
        });
        st.pending.insert(
            id,
            Pending {
                created: Instant::now(),
                program: runs.unwrap_or(program),
                argv,
                cwd,
                env,
                timeout_ms,
                sandboxed,
                named_secrets,
                pins,
                owner,
                memory_bound,
                owner_loss,
                envelope: None,
                credential,
                config,
                repo,
                hides,
                uploads: files_dir,
                files_mount,
            },
        );
        Ok(facts)
    }

    /// H9: maps each `pathArgs` entry (the whole argument, or its part after `split`) and the cwd that are `/files` or
    /// start with `/files/` to the uploads folder of the mount `files` names, checked as every mount request is (H3).
    /// Returns the mappings as the facts list them. Without `files`, nothing is mapped: a host with a `/files` of its
    /// own keeps it.
    fn map_files(
        &self,
        a: &Map<String, Value>,
        argv: &mut [String],
        cwd: &mut Option<String>,
    ) -> Result<FilesMapped, Fail> {
        let Some(f) = a.get("files") else { return Ok((vec![], None, None)) };
        let Value::Object(f) = f else { return fail("BadRequest", "files is {mount, session}") };
        let m = self.mount_of(f)?;
        let Some(dir) = m.uploads_dir()? else {
            return fail("BadRequest", format!("mount {:?} has no uploads folder for /files to name", m.id));
        };
        let mut out = Vec::new();
        for e in a.get("pathArgs").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]) {
            // A bad index or split is path_facts' to refuse.
            let Some(i) =
                e.get("arg").and_then(Value::as_u64).map(|i| i as usize).filter(|i| (1..argv.len()).contains(i))
            else {
                continue;
            };
            let (head, given) = match e.get("split").and_then(Value::as_str) {
                Some(sep) if !sep.is_empty() => match argv[i].split_once(sep) {
                    Some((h, v)) => (format!("{h}{sep}"), v.to_string()),
                    None => continue,
                },
                _ => (String::new(), argv[i].clone()),
            };
            if let Some(to) = files_to(&given, &dir)? {
                argv[i] = format!("{head}{to}");
                out.push(json!({ "index": i, "from": given, "to": to }));
            }
        }
        if let Some(c) = cwd.as_mut()
            && let Some(to) = files_to(c, &dir)?
        {
            out.push(json!({ "index": "cwd", "from": c.clone(), "to": to }));
            *c = to;
        }
        Ok((out, Some(dir), Some(m)))
    }

    /// H9 (H6 for a process): a path the program WRITES (`role: "write"`, from the manifest's operand roles) that
    /// resolves into a held `attached/`, by either name, refuses the call, and so does a written path the program
    /// walks (`walk`) that holds one beneath it. An absent role reads as read. The refusal names the path as the call
    /// wrote it (`/files/…` when it was mapped) and teaches the retry.
    fn refuse_written_attached(&self, spec: Option<&Value>, paths: &[Value], files: &[Value]) -> Result<(), Fail> {
        let specs = spec.and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
        let mut written: Vec<(String, PathBuf, bool)> = Vec::new();
        for (e, fact) in specs.iter().zip(paths) {
            match e.get("role") {
                None => {}
                Some(Value::String(r)) if r == "read" => {}
                Some(Value::String(r)) if r == "write" => {
                    let mapped = files.iter().find(|m| m["index"] == fact["arg"]).and_then(|m| m["from"].as_str());
                    let given = mapped.or(fact["given"].as_str()).unwrap_or_default().to_string();
                    let walked = e.get("walk") == Some(&Value::Bool(true));
                    // The link's own place too: a names write acts on the link.
                    for k in ["path", "link"] {
                        if let Some(p) = fact.get(k).and_then(Value::as_str) {
                            written.push((given.clone(), PathBuf::from(p), walked));
                        }
                    }
                }
                Some(_) => return fail("BadRequest", "pathArgs[].role is \"read\" or \"write\""),
            }
        }
        if written.is_empty() {
            return Ok(());
        }
        let mounts: Vec<Arc<Mount>> = self.state.lock().unwrap().mounts.values().cloned().collect();
        for (given, p, walked) in &written {
            if mounts.iter().any(|m| m.holds_in_attached(p)) {
                return fail(
                    "InAttached",
                    format!(
                        "{given} is in attached/, which holds the uploads as they were given: copy out of it, never into it"
                    ),
                );
            }
            if *walked && mounts.iter().any(|m| m.attached_beneath(p)) {
                return fail(
                    "InAttached",
                    format!(
                        "{given} holds attached/, which a recursive write there could change: name the file instead, as in {d}/notes.txt rather than {d}/",
                        d = given.trim_end_matches('/')
                    ),
                );
            }
        }
        Ok(())
    }

    fn path_facts(
        &self,
        spec: Option<&Value>,
        argv: &[String],
        cwd: &Path,
        roots: &[PathBuf],
    ) -> Result<Vec<Value>, Fail> {
        let Some(spec) = spec else { return Ok(vec![]) };
        let Some(list) = spec.as_array() else { return fail("BadRequest", "pathArgs is an array") };
        let mut out = Vec::new();
        // The files the sandbox holds at each root's top, a hardlink to a dotenv file among them: a name cannot show
        // that a template (or `notes.txt`) is one, so a path among these is secret whatever it is called.
        let held =
            if list.is_empty() { vec![] } else { sandbox::root_top_secrets_with(roots, &[], &self.held_now().0) };
        for e in list {
            let i = e.get("arg").and_then(Value::as_u64).map(|i| i as usize);
            let Some(i) = i.filter(|i| (1..argv.len()).contains(i)) else {
                return fail("BadRequest", "pathArgs[].arg is the index of an argument after argv[0]");
            };
            let given = match e.get("split") {
                None => argv[i].as_str(),
                Some(Value::String(sep)) if !sep.is_empty() => match argv[i].split_once(sep.as_str()) {
                    Some((_, v)) => v,
                    None => return fail("BadRequest", format!("argument {i} has no {sep:?}")),
                },
                Some(_) => return fail("BadRequest", "pathArgs[].split is a non-empty string"),
            };
            let r = facts::resolve_path(given, cwd);
            // A symlink's own place: a names write acts on the link, a reader on its target. Both must be in a root.
            let link = facts::link_of(given, cwd);
            let link_in_root = match &link {
                None => true,
                Some(Ok(l)) => facts::in_roots(l, roots),
                Some(Err(_)) => false,
            };
            let link_secret = matches!(&link, Some(Ok(l)) if facts::looks_secret(l));
            let secret = facts::looks_secret(&r.path)
                || facts::looks_secret(Path::new(given))
                || link_secret
                || held.contains(&r.path);
            let mut fact = json!({
                "arg": i, "given": given, "path": r.path,
                "inRoot": r.clean && facts::in_roots(&r.path, roots) && link_in_root,
                "secret": secret, "exists": r.exists,
            });
            if let Some(l) = &link {
                fact["link"] = json!(l.as_ref().unwrap_or_else(|p| p));
            }
            // A recursive reader's argument: what lies beneath it, which it reads without naming.
            if e.get("walk") == Some(&Value::Bool(true)) {
                fact["containsSecret"] = json!(walk::contains_secret(&r.path, walk::WALK_CAP));
            }
            // An interpreted script's entrypoint: the hash its manifest is pinned by, of the file after symlinks.
            match e.get("hash") {
                None | Some(Value::Bool(false)) => {}
                Some(Value::Bool(true)) => fact["sha256"] = json!(facts::file_sha256(&r.path)),
                Some(_) => return fail("BadRequest", "pathArgs[].hash is a boolean"),
            }
            out.push(fact);
        }
        Ok(out)
    }

    /// Runs a pending call. Answers `seq` itself, BEFORE the call can end, so `done` never overtakes the answer.
    async fn start(self: &Arc<Self>, seq: &Value, a: &Map<String, Value>) -> Result<(), Fail> {
        let id = req_str(a, "id")?;
        let mut p = {
            let mut st = self.state.lock().unwrap();
            if st.running.len() >= MAX_RUNNING {
                return fail("Busy", format!("{MAX_RUNNING} calls are already running"));
            }
            match st.pending.remove(id) {
                Some(p) if p.created.elapsed() < PENDING_TTL => p,
                _ => return fail("UnknownId", format!("no pending call {id:?}")),
            }
        };
        p.envelope = parse_envelope(a.get("envelope"))?;
        p.envelope = applied_envelope(&p);
        let asks = parse_grant(a.get("grant"))?;
        // The work tree before the program runs (H13), then the protected names: `done` reports what changed since.
        let snap = self.snapshot(&p).await;
        let protected = tripwire::snapshot(&p.config.roots);
        // Kept until the call has its row, so that a grant is decided before another call looked at the disk or after its
        // row is there. Nothing is awaited meanwhile.
        let (run, starting) = match asks {
            true => self.grant(&mut p).await.map(|(r, l)| (Some(r), l))?,
            false => (None, self.starting(&[&p])?),
        };
        let launched = self.launch(id, &p, Stdio::null(), false, run.as_ref());
        if let (Err(_), Some(r)) = (&launched, &run) {
            self.end_grant(r, false);
        }
        let (running, _, unapplied, recall, footing) = launched?;
        self.remember(&[recall]);
        let pid = running.pid;
        let (cancel, meter, lives) = self.register(id, pid, &p, &protected, footing, false);
        drop(starting);
        self.send(json!({ "seq": seq, "value": { "id": id, "pid": pid, "unappliedShows": unapplied } }));
        self.supervise(id.to_string(), running, (cancel, meter, lives), &p, protected, snap, run);
        Ok(())
    }

    /// Decides on the grant a `start` asks for (src/grant.rs) and makes what the command needs. The call then runs under
    /// the grant's own bounds: it writes no root but for what the grant lifts, and execs git alone.
    async fn grant(&self, p: &mut Pending) -> Result<(grant::Run, Option<owners::StartLock>), Fail> {
        let refuse = |m: String| Fail("GrantRefused", m);
        if matches!(self.host.transport, Transport::Hub { .. }) {
            return fail("GrantRefused", "a grant is not offered over the hub");
        }
        if !p.sandboxed || !self.offers_grants() {
            return fail("GrantRefused", "a grant is only for a call in a sandbox that can hold it to git alone");
        }
        if p.credential.is_some() || !p.env.plain.is_empty() || !p.env.secrets.is_empty() {
            return fail("GrantRefused", "a call with a grant carries no credential and sets no environment variable");
        }
        let ask = grant::Ask {
            argv: p.argv.clone(),
            program: p.program.clone(),
            cwd: p.cwd.clone(),
            roots: p.config.roots.clone(),
            path: p.config.path.clone(),
            hides: p.hides.list.clone(),
        };
        let checked = tokio::task::spawn_blocking(move || grant::check(&ask))
            .await
            .map_err(|e| Fail("Failed", e.to_string()))?
            .map_err(refuse)?;
        p.envelope = Some(Envelope { write: WriteScope::None, program_only: true, profile: None });
        let deadline = Instant::now() + ENTRY_WAIT;
        loop {
            if let Some(run) = self.take_grant(&checked, &p.config.roots)? {
                return Ok(run);
            }
            if Instant::now() >= deadline {
                return fail(
                    "GrantRefused",
                    "another git worktree add of a folder with this name is still starting: run the command again",
                );
            }
            tokio::time::sleep(ENTRY_LOOK).await;
        }
    }

    /// Makes `.git/worktrees` and an `add`'s folder, works out the entry, and refuses while a call that does not hold
    /// `.git/worktrees` runs. `None` while another call of this host is still to make the entry this one would get: git
    /// takes the first free name, so there is one such call at a time.
    fn take_grant(
        &self,
        c: &grant::Checked,
        roots: &[PathBuf],
    ) -> Result<Option<(grant::Run, Option<owners::StartLock>)>, Fail> {
        let refuse = |m: String| Fail("GrantRefused", m);
        let linux = self.host.sandbox.kind == Some(sandbox::Kind::Bwrap);
        // macOS holds what a `remove` may delete by its path, so there it runs alone on the roots it works in.
        let alone: Vec<PathBuf> = match &c.what {
            grant::What::Remove(folder, _) if !linux => {
                roots.iter().filter(|r| folder.starts_with(r) || c.repo.starts_with(r)).cloned().collect()
            }
            _ => vec![],
        };
        let lock = if linux || !alone.is_empty() {
            self.ledger.as_ref().and_then(|l| l.lock_starts(true))
        } else {
            self.not_alone(roots)?
        };
        let removes = matches!(c.what, grant::What::Remove(..));
        if removes && lock.is_none() {
            return Err(refuse(
                "this host cannot lock its state directory, so it cannot keep other calls out while it removes \
                 a worktree"
                    .into(),
            ));
        }
        if !alone.is_empty() && self.any_row(|e| e.may_write(&alone)) {
            return fail(
                "Busy",
                format!(
                    "another command is still running that may write in {}: run this command again when that one has \
                         ended",
                    gitconfig::shown_path(&alone[0])
                ),
            );
        }
        grant::unmoved(&c.held).map_err(refuse)?;
        let mut held = c.held.clone();
        let worktrees = c.worktrees();
        // Read again under the lock: a name made since the check is among those the call does not write.
        let before = grant::entries(&worktrees).map_err(refuse)?;
        if matches!(c.what, grant::What::Add(_))
            && let Err(e) = c.held(Some(&c.git())).map_err(refuse)?.make(std::ffi::OsStr::new("worktrees"))
            && e.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(refuse(format!("the repository's .git/worktrees cannot be made: {e}")));
        }
        // A `prune` with none has nothing to remove, and makes none.
        let made = std::fs::symlink_metadata(&worktrees).ok();
        if made.as_ref().is_some_and(|m| !m.is_dir()) {
            return Err(refuse("the repository's .git/worktrees is not a directory".into()));
        }
        if made.is_some() && !held.iter().any(|h| h.same.path == worktrees) {
            let trees = grant::Held::open(&worktrees);
            held.push(trees.map_err(|_| refuse("the repository's .git/worktrees is not a directory".into()))?);
        }
        if linux && made.is_some() && self.any_row(|e| e.may_fill(&worktrees)) {
            return fail(
                "Busy",
                format!(
                    "another command is still running that could write in .git/worktrees of {}: run this command \
                     again when that one has ended",
                    gitconfig::shown_path(&c.repo)
                ),
            );
        }
        let at = |names: &std::collections::BTreeSet<std::ffi::OsString>, but: Option<&Path>| -> Vec<PathBuf> {
            names.iter().map(|n| worktrees.join(n)).filter(|p| Some(p.as_path()) != but).collect()
        };
        let lift = match &c.what {
            grant::What::Prune => grant::Lift::Prune { worktrees: worktrees.clone() },
            grant::What::Remove(folder, entry) => grant::Lift::Remove {
                folder: folder.clone(),
                beside: if linux { grant::beside(folder).map_err(refuse)? } else { vec![] },
                entry: entry.clone(),
                others: at(&before, Some(entry)),
            },
            grant::What::Add(folder) => {
                let mut st = self.state.lock().unwrap();
                let Some(entry) = free_entry(&st.given, &worktrees, folder) else { return Ok(None) };
                let parent = c.held(folder.parent()).map_err(refuse)?;
                let made = parent.make(folder.file_name().unwrap_or_default()).map_err(|e| match e.kind() {
                    std::io::ErrorKind::AlreadyExists => refuse("something is at the path already".into()),
                    _ => refuse(format!("the folder cannot be made: {e}")),
                })?;
                held.push(made);
                st.given.insert(entry.clone(), true);
                grant::Lift::Add {
                    git: c.repo.join(".git"),
                    existing: at(&before, None),
                    folder: folder.clone(),
                    entry,
                }
            }
        };
        let read_only = if linux { lift.read_only().map_err(refuse)? } else { vec![] };
        // A `remove` keeps the lock until its row is there: a file call then either ended before it, or sees the row.
        let lock = lock.filter(|_| !linux || removes);
        let removing = match &c.what {
            grant::What::Remove(folder, _) => Some(c.held(Some(folder)).map_err(refuse)?.same.id()),
            _ => None,
        };
        Ok(Some((
            grant::Run { lift, worktrees, before, roots: roots.to_vec(), held, read_only, alone, removing },
            lock,
        )))
    }

    /// Whether `is` holds for a running call: of this host, of another one, or an orphan.
    fn any_row(&self, is: impl Fn(&Entry) -> bool) -> bool {
        let runs = |e: &Entry| is(e) && !owners::members_of(e).is_empty();
        let mine = self.state.lock().unwrap().entries();
        // A call of this host counts until its `done`; a group a session registered, while it has members.
        if mine.iter().any(|e| if e.registered { runs(e) } else { is(e) }) {
            return true;
        }
        let others = self.host.owners_dir.as_ref().map(|dir| owners::other_rows(dir, self.ledger.as_ref()));
        // Another host's row may be of a call that has ended since.
        others.into_iter().flatten().any(|e| runs(&e))
    }

    /// [`Self::not_alone`] for the calls of one `start`: a call that writes no root starts at any time.
    fn starting(&self, stages: &[&Pending]) -> Result<Option<owners::StartLock>, Fail> {
        match stages.iter().find(|p| writes(p)) {
            Some(p) => self.not_alone(&p.config.roots),
            None => Ok(None),
        }
    }

    /// Before anything of this host writes in `roots`: `Busy` while a call runs alone on one of them. None starts until
    /// the returned lock is dropped.
    fn not_alone(&self, roots: &[PathBuf]) -> Result<Option<owners::StartLock>, Fail> {
        let lock = self.ledger.as_ref().and_then(|l| l.lock_starts(false));
        if self.any_row(|e| owners::overlap(&e.alone, roots)) {
            return fail("Busy", REMOVE_RUNS);
        }
        Ok(lock)
    }

    /// Whether a file may be put into `dir` or taken out of it: `Busy` while a call removes a folder that is, or holds,
    /// this very directory. Asked with the lock of [`Self::not_alone`] held.
    fn not_removed(&self, dir: &OwnedFd) -> Result<(), Fail> {
        // A directory whose place cannot be read (it is gone, say) counts as inside.
        let above = fsx::lies_in(dir).ok();
        if self.any_row(|e| e.removing.is_some_and(|d| above.as_ref().is_none_or(|a| a.contains(&d)))) {
            return fail("Busy", REMOVE_RUNS);
        }
        Ok(())
    }

    /// The directory a put or a store holds, while there is one.
    fn staged_dir(&self, id: &str) -> Result<Option<OwnedFd>, Fail> {
        let st = self.state.lock().unwrap();
        let staged = st.puts.get(id).or_else(|| st.stores.get(id).map(|s| &s.staged));
        staged.map(|s| s.dir().try_clone()).transpose().map_err(|e| Fail("Failed", e.to_string()))
    }

    /// What is left to do when a call with a grant has ended, or did not start: `ok` is exit 0. Returns `done.grant`.
    fn end_grant(&self, run: &grant::Run, ok: bool) -> Value {
        let replaced = run.undo_replaced();
        if !ok {
            run.undo_folder();
        }
        let mut st = self.state.lock().unwrap();
        let mut own = None;
        if let grant::Lift::Add { entry, .. } = &run.lift {
            st.given.insert(entry.clone(), false);
            own = Some(entry);
        }
        let others: Vec<PathBuf> = st.given.keys().filter(|p| Some(*p) != own).cloned().collect();
        // With no `add` left, none of these names is of a call that ran beside a later one.
        if !st.given.values().any(|runs| *runs) {
            st.given.clear();
        }
        drop(st);
        let mut v = run.report(&others);
        if replaced {
            // What is at the path is not what this call made.
            v["folder"] = Value::Null;
            v["replaced"] = json!(true);
        }
        v
    }

    /// Runs several pending calls joined by OS pipes: each stage's stdout is the next one's stdin, and only the last
    /// stage's stdout is held. Validation is all or nothing and happens before anything starts; the answer comes before
    /// any stage's `done`.
    async fn pipe(self: &Arc<Self>, seq: &Value, a: &Map<String, Value>) -> Result<(), Fail> {
        let bad = || Fail("BadRequest", format!("ids is an array of 2..={MAX_PIPE_STAGES} distinct strings"));
        let ids = string_array(a.get("ids")).ok_or_else(bad)?;
        if !(2..=MAX_PIPE_STAGES).contains(&ids.len()) || (1..ids.len()).any(|i| ids[..i].contains(&ids[i])) {
            return Err(bad());
        }
        let envelopes = parse_envelopes(a.get("envelopes"), ids.len())?;
        let mut stages: Vec<Pending> = {
            let mut st = self.state.lock().unwrap();
            let live = |p: &Pending| p.created.elapsed() < PENDING_TTL;
            if let Some(id) = ids.iter().find(|id| !st.pending.get(*id).is_some_and(live)) {
                return fail("UnknownId", format!("no pending call {id:?}"));
            }
            if st.running.len() + ids.len() > MAX_RUNNING {
                return fail("Busy", format!("{MAX_RUNNING} calls at most are running at once"));
            }
            ids.iter().filter_map(|id| st.pending.remove(id)).collect()
        };
        for (p, e) in stages.iter_mut().zip(envelopes) {
            p.envelope = e;
            p.envelope = applied_envelope(p);
        }
        // One snapshot for every stage, taken before the first starts: each stage's `done` reports the pipe's changes.
        // Every stage has the same roots: `configure` drops every pending call, so no stage predates the current config.
        // Likewise one snapshot of the work tree (H13): the first stage's repository, each stage's `done` reporting
        // against it.
        let snap = self.snapshot(&stages[0]).await;
        let protected = tripwire::snapshot(&stages[0].config.roots);
        // One lock for the whole pipe, kept until every stage has its row.
        let starting = self.starting(&stages.iter().collect::<Vec<_>>())?;
        let mut started: Vec<runner::Running> = Vec::new();
        let mut footings: Vec<Footing> = Vec::new();
        let mut unapplied: Vec<Value> = Vec::new();
        // Every stage resolves its hides against the memory as it was before the pipe; the stages' recalls are applied
        // together once all have started, so no stage's show undoes another's hold.
        let mut recalls: Vec<Recall> = Vec::new();
        let mut failure = None;
        let mut stdin = Stdio::null();
        for (i, (id, p)) in ids.iter().zip(&stages).enumerate() {
            match self.launch(id, p, stdin, i + 1 < stages.len(), None) {
                Ok((r, next, u, m, f)) => {
                    started.push(r);
                    footings.push(f);
                    unapplied.push(u);
                    recalls.push(m);
                    // A stage whose stdout could not be handed on has started all the same: it is ended below with
                    // the others, and its recall counts.
                    match next.transpose() {
                        Ok(next) => stdin = next.unwrap_or_else(Stdio::null),
                        Err(f) => {
                            failure = Some(f);
                            break;
                        }
                    }
                }
                Err(f) => {
                    failure = Some(f);
                    break;
                }
            }
        }
        // The stages that started ran, even if a later one failed to: their recalls count.
        self.remember(&recalls);
        if let Some(f) = failure {
            drop(starting);
            // The stages already started never get a `done`: end them, and drop their temp directories.
            for (r, id) in started.into_iter().zip(&ids) {
                runner::abort(r).await;
                self.host.store.remove_call_tmp(id);
            }
            return Err(f);
        }
        let pids: Vec<u32> = started.iter().map(|r| r.pid).collect();
        let last = stages.len() - 1;
        let handles: Vec<_> = ids
            .iter()
            .zip(&pids)
            .zip(&stages)
            .zip(footings)
            .enumerate()
            .map(|(i, (((id, pid), p), f))| self.register(id, *pid, p, &protected, f, i < last))
            .collect();
        drop(starting);
        // `unappliedShows` is one list per stage, beside `ids` and `pids`: each stage resolved the list on its own.
        self.send(json!({ "seq": seq, "value": { "ids": ids, "pids": pids, "unappliedShows": unapplied } }));
        for (((id, r), handle), p) in ids.into_iter().zip(started).zip(handles).zip(&stages) {
            self.supervise(id, r, handle, p, protected.clone(), snap.clone(), None);
        }
        Ok(())
    }

    /// What one call's sandbox means for the session's memory: the root-top files it is held from, and those a `show`
    /// released. A later call holds a remembered file under whatever root-top name it has then, so renaming or removing
    /// the held-name link that reached it (which Linux cannot refuse) does not release it.
    fn recall(plan: &Plan, hides: &sandbox::Hides) -> Recall {
        use std::os::unix::fs::MetadataExt;
        let unheld: Vec<PathBuf> = plan.allow_read.iter().chain(&hides.shown).cloned().collect();
        let held = sandbox::root_top_groups_with(&plan.roots, &unheld, &hides.earlier)
            .iter()
            .flatten()
            .filter_map(|m| {
                let md = std::fs::metadata(&m.path).ok()?;
                // The root the name is in, which the record is pruned with: a target outside every root, its folder.
                let root = plan.roots.iter().find(|r| m.path.starts_with(r)).cloned();
                let root = root.or_else(|| m.path.parent().map(Path::to_path_buf))?;
                Some(held::File { dev: md.dev(), ino: md.ino(), root })
            })
            .collect();
        let shown =
            hides.shown.iter().filter_map(|p| std::fs::metadata(p).ok()).map(|md| (md.dev(), md.ino())).collect();
        Recall { held, shown, links: hides.links.clone() }
    }

    /// Applies the recalls of one call, or of every stage of a pipe at once, to the session's memory. Held wins: every
    /// file any of them held is remembered, and a file is forgotten only if one of them showed it and none held it, so
    /// a pipe's memory does not depend on the order of its stages.
    fn remember(&self, recalls: &[Recall]) {
        apply_recalls(&mut self.state.lock().unwrap().held, recalls);
        // The record as another host may have left it, with these recalls folded in, becomes the memory.
        if let Ok(store) = &self.held
            && let Ok(m) = store.update(|m| apply_recalls(m, recalls))
        {
            self.state.lock().unwrap().held = m;
        }
    }

    /// The session's memory of held files' inodes and of hidden links' targets, as it is now.
    fn held_now(&self) -> (sandbox::Earlier, Vec<held::Link>) {
        let st = self.state.lock().unwrap();
        (st.held.inodes(), st.held.links.clone())
    }

    /// Builds and starts one pending call: its temp directory, scrubbed environment and sandbox wrapping, with `stdin`
    /// as its standard input. With `pipe_out` its stdout is handed back as the next stage's stdin instead of being
    /// held, and with it the shows the sandbox it started under did not apply (`unappliedShows`). On failure nothing
    /// of it is left behind, except when its stdout cannot be handed on: the call has started by then, so it comes
    /// back with the error in place of the stdin, for the pipe to end it and still count its recall.
    fn launch(
        &self,
        id: &str,
        p: &Pending,
        stdin: Stdio,
        pipe_out: bool,
        run: Option<&grant::Run>,
    ) -> Result<Launched, Fail> {
        let lift = run.map(|r| &r.lift);
        // A pinned file that changed since its facts were read is a different program than the one judged.
        if let Some((path, _)) = p.pins.iter().find(|(path, h)| facts::file_sha256(path) != *h) {
            return fail("PinChanged", format!("{} changed after its facts were read", path.display()));
        }
        // An envelope is a request for a bound. An unsandboxed call holds no bound, so it may not
        // claim one: refuse, never run wide while `done` says otherwise.
        if !p.sandboxed && p.envelope.is_some() {
            return fail("SandboxFailed", "this call is not sandboxed, so it cannot hold an envelope");
        }
        let store = &self.host.store;
        let tmp = store.call_tmp(id).map_err(|e| Fail("SpawnFailed", format!("temp dir: {e}")))?;
        let failed = |f: Fail| {
            store.remove_call_tmp(id);
            Err(f)
        };
        let path = match std::env::join_paths(&p.config.path) {
            Ok(path) => path,
            Err(e) => return failed(Fail("SpawnFailed", e.to_string())),
        };
        let mut envmap = match env::build(
            &*self.host.host_env,
            &path.to_string_lossy(),
            &tmp.to_string_lossy(),
            &p.env,
            self.host.secrets.as_ref(),
        ) {
            Ok(m) => m,
            Err(_) => return failed(Fail("SecretUnavailable", "a secret went away between spawn and start".into())),
        };
        let mut call_proxy: Option<crate::proxy::Proxy> = None;
        let mut calls_git = credential::CallsGit::default();
        let mut git_names: Vec<PathBuf> = vec![];
        if let Some(g) = &p.credential {
            // The token is read now, after the verdict, from the call's own resolved binary run unconfined; the fetch
            // sees the host's identity and PATH, nothing the call set. No token: the call never starts.
            let mut base = vec![("PATH".to_string(), path.to_string_lossy().into_owned())];
            for k in ["HOME", "USER", "LOGNAME"] {
                if let Some(v) = (self.host.host_env)(k) {
                    base.push((k.to_string(), v));
                }
            }
            let token = match credential::fetch_token(g.provider, &p.program, &base, &*self.host.host_env) {
                Ok(t) => t,
                Err(m) => return failed(Fail("SecretUnavailable", m)),
            };
            let config_dir = tmp.join(g.provider.name);
            if let Err(e) = std::fs::create_dir(&config_dir) {
                return failed(Fail("SpawnFailed", format!("config dir: {e}")));
            }
            envmap.insert(g.provider.token_env.into(), token);
            envmap.insert(g.provider.config_env.into(), config_dir.to_string_lossy().into_owned());
            envmap.extend(g.provider.fixed_env.iter().map(|(k, v)| (k.to_string(), v.to_string())));
            envmap.extend(credential::GIT_ENV.iter().map(|(k, v)| (k.to_string(), v.to_string())));
            // The call's one way out (src/proxy.rs): the profile allows only this port, and the env routes to it. On
            // Linux the proxy is a unix socket bound into the sandbox, which the call's forwarder serves on this port.
            let started = if cfg!(target_os = "linux") {
                store.call_sock(id).and_then(|s| crate::proxy::start_unix(&s, g.hosts.clone(), g.ports.clone()))
            } else {
                crate::proxy::start(g.hosts.clone(), g.ports.clone())
            };
            let px = match started {
                Ok(px) => px,
                Err(e) => return failed(Fail("SpawnFailed", format!("proxy: {e}"))),
            };
            let url = format!("http://127.0.0.1:{}", px.port);
            envmap.extend(credential::PROXY_ENV.iter().map(|k| (k.to_string(), url.clone())));
            envmap.extend(credential::NO_PROXY_ENV.iter().map(|k| (k.to_string(), String::new())));
            call_proxy = Some(px);
            // A credentialed gh may run git. Where that is macOS's launcher, the git behind it is the first on the PATH.
            let in_root = |x: &Path| facts::in_roots(x, &p.config.roots);
            calls_git = credential::git_set(Some(&path.to_string_lossy()), &in_root);
            if let Some(git) = &calls_git.behind {
                let state = self.host.owners_dir.as_deref();
                // A place whose path holds a `:` cannot be on a PATH: it counts as no place.
                let found = state.and_then(|d| crate::launcher::place(d, git)).and_then(|place| {
                    let first = std::env::join_paths(std::iter::once(&place.bin).chain(&p.config.path)).ok()?;
                    Some((first, place.names))
                });
                match found {
                    Some((first, names)) => {
                        envmap.insert("PATH".into(), first.to_string_lossy().into_owned());
                        git_names = names;
                    }
                    // With no place for it the call execs no git, as with none behind the launcher.
                    None => calls_git = credential::CallsGit::default(),
                }
            }
        }
        let mut unapplied = p.hides.unapplied_json();
        let mut recall = Recall::default();
        if lift.is_some() {
            // A hook the repository or the person's own configuration names does not run: git looks for them here.
            let hooks = tmp.join("no-hooks");
            if let Err(e) = std::fs::create_dir(&hooks) {
                return failed(Fail("SpawnFailed", format!("hooks dir: {e}")));
            }
            env::add_git_config(&mut envmap, "core.hooksPath", &hooks.to_string_lossy());
        }
        // On Linux a call with a grant writes of the roots what git itself writes there, which is no footing. On macOS a
        // `remove` runs beside none of them.
        let mut footing = Footing::default();
        if lift.is_some() && self.host.sandbox.kind != Some(sandbox::Kind::Bwrap) {
            footing.writes = p.config.roots.clone();
        }
        if lift.is_none() && writes(p) {
            footing.writes = p.config.roots.clone();
            // A call outside the sandbox holds none.
            let all = p.config.roots.iter().filter(|_| p.sandboxed).map(|r| r.join(".git").join("worktrees"));
            footing.worktrees = all.filter_map(|w| owners::which_dir(&w).map(|which| (w, which))).collect();
        }
        footing.alone = run.map(|r| r.alone.clone()).unwrap_or_default();
        footing.removing = run.and_then(|r| r.removing);
        let prepared = if p.sandboxed {
            let env = p.envelope.unwrap_or_else(Envelope::today);
            let exec = if env.program_only {
                let hashed: Vec<PathBuf> = p.pins.iter().map(|(x, _)| x.clone()).collect();
                let host_path = (self.host.host_env)("PATH");
                match sandbox::exec_set(&p.program, &hashed, host_path.as_deref()) {
                    Ok(mut set) => {
                        // Git and its https helpers under a credentialed gh, each with its own chain.
                        for g in &calls_git.set {
                            for x in sandbox::exec_set(g, &[], host_path.as_deref()).unwrap_or_default() {
                                if !set.contains(&x) {
                                    set.push(x);
                                }
                            }
                        }
                        // Git runs its own subcommands by the git in its exec path.
                        let own = lift.and_then(|_| credential::exec_path(&p.program, &path.to_string_lossy()));
                        for x in own
                            .map(|d| d.join("git"))
                            .filter(|g| g.is_file())
                            .into_iter()
                            .flat_map(|g| sandbox::exec_set(&g, &[], None).unwrap_or_default())
                        {
                            if !set.contains(&x) {
                                set.push(x);
                            }
                        }
                        ExecScope::ProgramOnly(set)
                    }
                    Err(m) => return failed(Fail("SandboxFailed", m)),
                }
            } else {
                ExecScope::Any
            };
            // Found now, and not at the spawn: what a call since made is held too. A call that writes no root needs none.
            let kept = if env.write == sandbox::WriteScope::None && lift.is_none() {
                Kept::default()
            } else {
                match kept::find(&p.config.roots) {
                    Ok(k) => Kept { missing: listed::find(&p.config.roots).missing(), ..k },
                    Err(m) => return failed(Fail("SandboxFailed", m)),
                }
            };
            let plan = Plan {
                roots: p.config.roots.clone(),
                tmp: tmp.clone(),
                // The session's held output, sockets and snapshots, and the host's own state dir (the owners
                // ledgers, the record of what the hides held): no call reads or writes what the host keeps about calls.
                hidden: [store.out_dir(), store.sock_dir(), store.snap_dir()]
                    .into_iter()
                    .map(Path::to_path_buf)
                    .chain(
                        [&self.host.owners_dir, &self.host.held_dir]
                            .into_iter()
                            .flatten()
                            .map(|d| d.canonicalize().unwrap_or_else(|_| d.clone())),
                    )
                    .collect(),
                allow_read: [p.named_secrets.clone(), git_names].concat(),
                home: (self.host.host_env)("HOME").map(PathBuf::from),
                outlives_host: matches!(p.owner_loss, OwnerLoss::Orphan(_)),
                write: env.write,
                exec,
                proxy: call_proxy.as_ref().map(|x| x.port),
                proxy_socket: call_proxy.as_ref().and_then(|x| x.socket.clone()),
                kept,
            };
            if !self.host.sandbox.can_hold(&plan) {
                return failed(Fail(
                    "SandboxFailed",
                    "this sandbox cannot hold the requested envelope (Landlock is unavailable)".into(),
                ));
            }
            // Linux masks only what exists, so the hides are walked again now: a file made since the spawn is held
            // too, and only one the call itself makes is not (PROTOCOL.md, "The hide list").
            // The session's memory as it is now: a call since the spawn may have held more.
            let (earlier, links) = self.held_now();
            let hides = if self.host.sandbox.kind == Some(sandbox::Kind::Bwrap) && !p.hides.list.is_empty() {
                match sandbox::resolve_hides_held(
                    p.hides.list.clone(),
                    &p.config.roots,
                    &p.named_secrets,
                    true,
                    &earlier,
                    &links,
                ) {
                    Ok(h) => h,
                    Err((_, m)) => return failed(Fail("SandboxFailed", m)),
                }
            } else {
                sandbox::Hides { earlier, ..p.hides.clone() }
            };
            recall = Self::recall(&plan, &hides);
            unapplied = hides.unapplied_json();
            let checks = run.map(grant::Run::checks).unwrap_or_default();
            let Some((prog, args)) = sandbox::wrap_granted(
                &self.host.sandbox,
                &plan,
                &hides,
                lift,
                &checks,
                &p.program,
                &p.argv[1..],
                &p.cwd,
            ) else {
                return failed(Fail("SandboxFailed", "the sandbox is not available".into()));
            };
            Prepared { program: prog, args, argv0: None, cwd: p.cwd.clone(), env: envmap, proxy: call_proxy }
        } else {
            Prepared {
                program: p.program.clone(),
                args: p.argv[1..].iter().map(Into::into).collect(),
                argv0: Some(p.argv[0].clone()),
                cwd: p.cwd.clone(),
                env: envmap,
                proxy: None,
            }
        };
        let code = if p.sandboxed { "SandboxFailed" } else { "SpawnFailed" };
        if let Some(Err(m)) = run.map(|r| grant::unmoved(&r.held)) {
            return failed(Fail("GrantRefused", m));
        }
        let mut running = match runner::spawn(prepared, stdin) {
            Ok(r) => r,
            Err(e) => return failed(Fail(code, e.to_string())),
        };
        let next = pipe_out.then(|| running.take_stdout().map_err(|e| Fail(code, format!("pipe: {e}"))));
        Ok((running, next, unapplied, recall, footing))
    }

    /// Records a started call in the owner table (and its ledger), starts the warden with the first one, and returns the
    /// handle `cancel` notifies, the call's footprint meter and its live output records (`piped_out`: its stdout goes
    /// to the next stage, so there is none to peek at).
    fn register(
        &self,
        id: &str,
        pid: u32,
        p: &Pending,
        protected: &Snapshot,
        footing: Footing,
        piped_out: bool,
    ) -> (Arc<Notify>, Arc<Meter>, Arc<Lives>) {
        let cancel = Arc::new(Notify::new());
        let meter = Arc::new(Meter::default());
        let lives = Arc::new(Lives::new(piped_out));
        let entry = Entry {
            id: id.to_string(),
            pgid: pid,
            start: procs::start_time(pid),
            owner: p.owner.clone(),
            started_ms: owners::now_ms(),
            deadline_ms: None,
            memory_bound: p.memory_bound,
            protected: Some(protected.clone()),
            members: Vec::new(),
            registered: false,
            writes: footing.writes.clone(),
            worktrees: footing.worktrees.clone(),
            alone: footing.alone.clone(),
            removing: footing.removing,
            store: Some(self.host.store.dir().to_path_buf()),
        };
        let mut st = self.state.lock().unwrap();
        if st.closed {
            runner::kill_now(pid);
            return (cancel, meter, lives);
        }
        let call = Call {
            entry,
            cancel: cancel.clone(),
            meter: meter.clone(),
            owner_loss: p.owner_loss,
            lives: Some(lives.clone()),
        };
        self.add_row(&mut st, call);
        (cancel, meter, lives)
    }

    /// Puts a row in the owner table and its ledger, and starts the warden with the first row.
    fn add_row(&self, st: &mut State, call: Call) {
        st.running.insert(call.entry.id.clone(), call);
        if let Some(l) = &self.ledger {
            l.write(&st.entries());
            if !st.warden {
                st.warden = true;
                if let Some(exe) = &self.host.warden {
                    l.start_warden(exe);
                }
            }
        }
    }

    /// `register`: a process group this connection started itself becomes a row of the owner table, owned by what the
    /// connection declares and bound to this connection, as a spawn is to its port (SHELL.md, the ruling of
    /// 2026-10-23). The host verifies nothing about who started it ([`crate::register::refusal`] lists what it does
    /// refuse) and is not its parent: the group is watched by sampling until nothing of it is left, held to its memory
    /// bound, and its `done` carries no exit status.
    fn register_group(self: &Arc<Self>, a: &Map<String, Value>) -> Result<Value, Fail> {
        let pgid = opt_u64(a, "pgid")?
            .and_then(|p| u32::try_from(p).ok())
            .ok_or_else(|| Fail("BadRequest", "pgid is a process group id".into()))?;
        let owner = match a.get("owner") {
            Some(o @ Value::Object(_)) if o.to_string().len() <= MAX_OWNER_BYTES => o.clone(),
            _ => return fail("BadRequest", format!("owner is an object of at most {MAX_OWNER_BYTES} bytes")),
        };
        if let Some(why) = crate::register::refusal(pgid) {
            return fail("BadRequest", why);
        }
        let others = match &self.host.owners_dir {
            Some(dir) => owners::other_rows(dir, self.ledger.as_ref()),
            None => vec![],
        };
        let mut st = self.state.lock().unwrap();
        let owned = |e: &Entry| e.pgid == pgid && owners::still_ours(e);
        if st.running.values().any(|c| owned(&c.entry)) || others.iter().any(owned) {
            return fail("BadRequest", format!("process group {pgid} is already a row of an owner table"));
        }
        if st.closed {
            return fail("BadRequest", "the port is closing");
        }
        if st.running.len() >= MAX_RUNNING {
            return fail("Busy", format!("{MAX_RUNNING} calls are already running"));
        }
        let (bound, max, loss) = match &st.config {
            Some(c) => (c.memory_bound, c.memory_max, c.owner_loss),
            None => (DEFAULT_MEMORY_BOUND, DEFAULT_MEMORY_MAX, OwnerLoss::Kill),
        };
        let memory_bound = opt_u64(a, "memoryBound")?.unwrap_or(bound).clamp(MIN_MEMORY_BOUND, max);
        let owner_loss = OwnerLoss::parse(a.get("onOwnerLoss"), opt_u64(a, "orphanTimeoutMs")?, loss)?;
        let id = format!("r{}", st.next_id);
        st.next_id += 1;
        let entry = Entry {
            id: id.clone(),
            pgid,
            start: procs::start_time(pgid),
            owner,
            started_ms: owners::now_ms(),
            deadline_ms: None,
            memory_bound,
            protected: None,
            members: Vec::new(),
            registered: true,
            writes: vec![],
            worktrees: vec![],
            alone: vec![],
            removing: None,
            store: None,
        };
        let cancel = Arc::new(Notify::new());
        let meter = Arc::new(Meter::default());
        // The first sample before the answer, so a `status` or `owner` right after it already sees the members.
        meter.sample(owners::members_of(&entry));
        self.add_row(
            &mut st,
            Call { entry: entry.clone(), cancel: cancel.clone(), meter: meter.clone(), owner_loss, lives: None },
        );
        drop(st);
        self.watch_registered(entry, cancel, meter);
        Ok(json!({ "id": id, "pid": pgid, "memoryBound": memory_bound, "onOwnerLoss": owner_loss.json() }))
    }

    /// Samples a registered group until nothing of it is left, it passes its memory bound (killed, `killed: "oom"`),
    /// or `cancel` (SIGTERM, then SIGKILL after the grace), then sends its `done`.
    fn watch_registered(self: &Arc<Self>, entry: Entry, cancel: Arc<Notify>, meter: Arc<Meter>) {
        let s = self.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let now = |m: &Meter| Entry { members: m.tracked(), ..entry.clone() };
            let mut tick = tokio::time::interval(runner::WATCH_EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let (mut killed, mut cancelled) = (None, false);
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let members = owners::members_of(&now(&meter));
                        if members.is_empty() {
                            break;
                        }
                        if meter.sample(members) > entry.memory_bound {
                            killed = Some("oom");
                            owners::kill_if_ours(&now(&meter));
                            break;
                        }
                    }
                    _ = cancel.notified() => {
                        cancelled = true;
                        if owners::group_is_ours(&now(&meter)) {
                            runner::terminate_group(
                                entry.pgid,
                                || owners::still_ours(&now(&meter)),
                                || owners::kill_if_ours(&now(&meter)),
                            )
                            .await;
                        } else {
                            owners::kill_if_ours(&now(&meter));
                        }
                        break;
                    }
                }
            }
            {
                let mut st = s.state.lock().unwrap();
                st.running.remove(&entry.id);
                if let Some(l) = s.ledger.as_ref().filter(|_| !st.closed) {
                    l.write(&st.entries());
                }
            }
            use std::sync::atomic::Ordering::Relaxed;
            s.send(json!({ "event": "done", "id": entry.id, "registered": true,
                "diff": null, "diffReason": owners::no_diff(true),
                "code": null, "signal": null, "ok": null,
                "timedOut": false, "cancelled": cancelled, "durationMs": started.elapsed().as_millis() as u64,
                "killed": killed, "peakFootprint": meter.peak.load(Relaxed), "memoryBound": entry.memory_bound,
                "cpuMs": meter.cpu_ms.load(Relaxed) }));
        });
    }

    /// `owner`: whose process `pid` is, by the owner tables and the descendant walk each row already does, never by
    /// `ps`: this connection's rows, then (over native messaging only) every other host's rows in the state directory.
    /// A process no row reaches is nobody's, and that is the answer.
    fn owner_of(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let pid = opt_u64(a, "pid")?
            .and_then(|p| u32::try_from(p).ok())
            .filter(|p| *p > 0)
            .ok_or_else(|| Fail("BadRequest", "pid is a process id".into()))?;
        let holds = |e: &Entry| owners::members_of(e).iter().any(|(p, _)| *p == pid);
        let answer = |e: &Entry, host: &str| {
            json!({ "owner": e.owner, "id": e.id, "kind": e.kind(), "pgid": e.pgid, "host": host,
                    "orphan": e.deadline_ms.is_some() })
        };
        let mine: Vec<Entry> = {
            let st = self.state.lock().unwrap();
            st.running.values().map(|c| Entry { members: c.meter.tracked(), ..c.entry.clone() }).collect()
        };
        if let Some(e) = mine.iter().find(|e| holds(e)) {
            return Ok(answer(e, "this"));
        }
        // Over the hub a caller is answered from its own table only: the other rows name other people's sessions.
        if let (Transport::Native, Some(dir)) = (&self.host.transport, &self.host.owners_dir) {
            if let Some(e) = owners::other_rows(dir, self.ledger.as_ref()).iter().find(|e| holds(e)) {
                return Ok(answer(e, "other"));
            }
        }
        Ok(json!({ "owner": null }))
    }

    /// The work tree's snapshot before a call starts (H13), off the async threads: a null diff's reason when the call
    /// acts in no repository or the snapshot fails.
    async fn snapshot(&self, p: &Pending) -> CallSnap {
        let taken = match &p.repo {
            None => Err("not a git repository".to_string()),
            Some(repo) => {
                let (git, repo, base, uploads) = (
                    Git::on(&p.config.path),
                    repo.clone(),
                    self.host.store.snap_dir().to_path_buf(),
                    p.uploads.clone(),
                );
                tokio::task::spawn_blocking(move || CallSnapshot::take(git, &repo, &base, uploads.as_deref()))
                    .await
                    .unwrap_or_else(|e| Err(format!("the snapshot failed: {e}")))
            }
        };
        Arc::new(Mutex::new(taken))
    }

    /// Sees a started call to its end in the background, then sends its `done`.
    #[allow(clippy::too_many_arguments)]
    fn supervise(
        self: &Arc<Self>,
        id: String,
        running: runner::Running,
        (cancel, meter, lives): (Arc<Notify>, Arc<Meter>, Arc<Lives>),
        p: &Pending,
        protected: Snapshot,
        snap: CallSnap,
        run: Option<grant::Run>,
    ) {
        let s = self.clone();
        let store = self.host.store.clone();
        let limits = Limits {
            timeout: Duration::from_millis(p.timeout_ms),
            cap: p.config.output_cap,
            memory_bound: p.memory_bound,
        };
        let sandboxed = p.sandboxed;
        let envelope = p.envelope.unwrap_or_else(Envelope::today);
        let hosts = p.credential.as_ref().map(|g| g.hosts.clone());
        let cap = p.config.output_cap;
        let files_mount = p.files_mount.clone();
        tokio::spawn(async move {
            let o = runner::finish(running, store.clone(), cancel, limits, meter, lives).await;
            {
                let mut st = s.state.lock().unwrap();
                st.running.remove(&id);
                if let Some(l) = s.ledger.as_ref().filter(|_| !st.closed) {
                    l.write(&st.entries());
                }
            }
            store.remove_call_tmp(&id);
            let granted = run.as_ref().map(|r| s.end_grant(r, o.code == Some(0)));
            let changed = tripwire::report_but(&protected, run.as_ref().map(grant::Run::expected));
            let mut done = done_event(&id, o, sandboxed, envelope, &changed, &store);
            if let Some(g) = granted {
                let left = run.as_ref().and_then(grant::Run::left);
                if let Some(folder) = left.filter(|_| done["ok"] == json!(true)) {
                    done["ok"] = json!(false);
                    done["error"] =
                        json!({ "code": "FolderLeft", "message": folder_left(folder, g["entry"].is_null()) });
                }
                done["grant"] = g;
            }
            let (diff, reason) = diff_of(snap, cap, &store).await;
            done["diff"] = diff;
            if let Some(r) = reason {
                done["diffReason"] = json!(r);
            }
            if let Some(h) = hosts {
                // What the call's proxy admitted, beside its profile.
                done["envelope"]["hosts"] = json!(h);
            }
            // H14: the session's folder as the program left it, walked after it exited and before `done` is sent.
            if let Some(m) = files_mount {
                done["listing"] = tokio::task::spawn_blocking(move || m.listing()).await.unwrap_or_else(
                    |e| json!({ "error": { "code": "Failed", "message": format!("the listing failed: {e}") } }),
                );
            }
            s.send(done);
        });
    }

    /// Expands a pattern within the roots (src/glob.rs).
    async fn glob(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let config = self.state.lock().unwrap().config.clone();
        let Some(config) = config else { return fail("NotConfigured", "configure the session first") };
        let Some(cwd_given) = a.get("cwd").and_then(Value::as_str) else {
            return fail("BadRequest", "cwd is an absolute path");
        };
        if !Path::new(cwd_given).is_absolute() {
            return fail("BadRequest", "cwd is an absolute path");
        }
        let cwd = Path::new(cwd_given).canonicalize().ok().filter(|c| c.is_dir() && facts::in_roots(c, &config.roots));
        let Some(cwd) = cwd else {
            return fail("CwdOutsideRoots", facts::cwd_refusal(cwd_given, &config.roots));
        };
        let Some(pattern) = a.get("pattern").and_then(Value::as_str) else {
            return fail("BadRequest", "pattern is a string");
        };
        let pattern = glob::Pattern::parse(pattern).map_err(|m| Fail("BadRequest", m))?;
        let limit = opt_u64(a, "limit")?.unwrap_or(DEFAULT_GLOB_LIMIT).clamp(1, MAX_GLOB_LIMIT) as usize;
        let found = tokio::task::spawn_blocking(move || glob::expand(&cwd, &pattern, limit, walk::WALK_CAP))
            .await
            .map_err(|e| Fail("Failed", e.to_string()))?;
        Ok(json!({ "matches": found.matches, "truncated": found.truncated }))
    }

    fn discard(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let id = req_str(a, "id")?;
        let mut st = self.state.lock().unwrap();
        // A dropped put deletes its temp file.
        if st.pending.remove(id).is_some() || st.puts.remove(id).is_some() || st.stores.remove(id).is_some() {
            Ok(json!({}))
        } else {
            fail("UnknownId", format!("no pending call {id:?}"))
        }
    }

    /// Resolves a target path and holds its parent directory; writes nothing (docs/PROTOCOL.md, "put").
    fn put(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        no_attach(a)?;
        let config = self.state.lock().unwrap().config.clone();
        let Some(config) = config else { return fail("NotConfigured", "configure the session first") };
        let size = opt_u64(a, "size")?.ok_or_else(|| Fail("BadRequest", "size is a non-negative integer".into()))?;
        let mut path = req_str(a, "path")?.to_string();
        if path.contains('\0') {
            return fail("BadRequest", "path has no NUL");
        }
        let mut tilde: Vec<Value> = Vec::new();
        let home = self.host.home.as_deref();
        tilde.extend(tilde::apply(&mut path, json!("path"), home));
        let mut cwd_arg = match a.get("cwd") {
            None | Some(Value::Null) => None,
            Some(Value::String(c)) if !c.contains('\0') => Some(c.clone()),
            Some(_) => return fail("BadRequest", "cwd is a string with no NUL"),
        };
        if let Some(c) = cwd_arg.as_mut() {
            tilde.extend(tilde::apply(c, json!("cwd"), home));
        }
        let (parent_given, name) = put::split_target(&path).map_err(|m| Fail("BadRequest", m.into()))?;
        // A relative path needs a cwd, which is checked as `spawn` checks it.
        let cwd = if Path::new(&path).is_absolute() && cwd_arg.is_none() {
            PathBuf::from("/")
        } else {
            let Some(c) = cwd_arg.as_deref().filter(|c| Path::new(c).is_absolute()) else {
                return fail("BadRequest", "cwd is an absolute path");
            };
            match Path::new(c).canonicalize().ok().filter(|c| c.is_dir() && facts::in_roots(c, &config.roots)) {
                Some(c) => c,
                None => return fail("CwdOutsideRoots", facts::cwd_refusal(c, &config.roots)),
            }
        };
        if size > put::MAX_PUT {
            return fail("TooLarge", format!("size is at most {} bytes", put::MAX_PUT));
        }
        let parent = facts::resolve_path(parent_given, &cwd);
        if !parent.exists || !parent.path.is_dir() {
            return fail("NoParent", format!("{parent_given:?} is not an existing directory"));
        }
        let Some(root) = put::root_of(&parent.path, &config.roots).cloned() else {
            return fail("OutsideRoots", format!("{} is outside every root", parent.path.display()));
        };
        let rel = put::rel_of(&root, &parent.path, name);
        let full = parent.path.join(name);
        if put::refused_target(&full, &rel, &config.roots) {
            return fail("Protected", format!("{rel} is a protected or credential name, which no write may touch"));
        }
        let fd = put::open_parent(&parent.path).map_err(|e| Fail("Failed", e.to_string()))?;
        let kind = put::kind_at(&fd, name).map_err(|e| Fail("Failed", e.to_string()))?;
        put::kind_refusal(&kind, &rel)?;
        let (exists, existing_size) = match kind {
            put::Kind::File(n) => (true, json!(n)),
            _ => (false, Value::Null),
        };
        let mut st = self.state.lock().unwrap();
        st.sweep();
        if st.pending.len() + st.puts.len() + st.stores.len() >= MAX_PENDING {
            return fail("Busy", format!("{MAX_PENDING} calls already wait for a verdict"));
        }
        let id = format!("p{}", st.next_id);
        st.next_id += 1;
        let facts = json!({ "id": id, "path": full, "root": root, "rel": rel, "exists": exists,
                            "existingSize": existing_size, "size": size, "tilde": tilde,
                            "expiresInMs": PENDING_TTL.as_millis() as u64 });
        st.puts.insert(id.clone(), Staged::new(fd, name, &id, size, full, root, rel));
        Ok(facts)
    }

    /// Appends one chunk to a put, in order.
    fn write(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        no_attach(a)?;
        let id = req_str(a, "id")?;
        let offset =
            opt_u64(a, "offset")?.ok_or_else(|| Fail("BadRequest", "offset is a non-negative integer".into()))?;
        let encoded = a.get("bytes").and_then(|b| b.get("$bytes")).and_then(Value::as_str);
        let Some(encoded) = encoded else { return fail("BadRequest", "bytes is { \"$bytes\": base64 }") };
        // Before decoding anything large: base64 is 4 characters per 3 bytes.
        if encoded.len() as u64 > MAX_READ.div_ceil(3) * 4 {
            return fail("BadRequest", format!("a chunk is at most {MAX_READ} bytes"));
        }
        let data = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| Fail("BadRequest", format!("bytes is not base64: {e}")))?;
        // The first bytes make the temp file, beside the target.
        let _lock = match self.staged_dir(id)?.filter(|_| offset == 0) {
            Some(dir) => {
                let lock = self.ledger.as_ref().and_then(|l| l.lock_starts(false));
                self.not_removed(&dir)?;
                lock
            }
            None => None,
        };
        let mut st = self.state.lock().unwrap();
        st.sweep();
        let p = match st.puts.get_mut(id) {
            Some(p) => p,
            None => match st.stores.get_mut(id) {
                Some(s) => &mut s.staged,
                None => return fail("UnknownId", format!("no put or store {id:?}")),
            },
        };
        p.append(offset, &data, MAX_READ)?;
        Ok(json!({ "id": id, "received": p.received }))
    }

    /// Puts a completed upload in place. The put is gone afterwards, whatever the outcome, except a commit that
    /// arrives short of the size, which can still be continued.
    fn commit(&self, a: &Map<String, Value>) -> Result<Value, Refusal> {
        let id = req_str(a, "id")?;
        let replace = opt_bool(a, "replace")?.unwrap_or(false);
        let path = {
            let mut st = self.state.lock().unwrap();
            st.sweep();
            if st.stores.contains_key(id) {
                drop(st);
                return self.commit_store(id, a.get("splice"));
            }
            match st.puts.get(id) {
                None => return Err(Fail("UnknownId", format!("no put or store {id:?}")).into()),
                Some(p) if p.received != p.size => {
                    let m = format!("{} of the declared {} bytes arrived", p.received, p.size);
                    return Err(Fail("BadRequest", m).into());
                }
                Some(p) => p.path.clone(),
            }
        };
        let _lock = self.not_alone(std::slice::from_ref(&path))?;
        if let Some(dir) = self.staged_dir(id)? {
            self.not_removed(&dir)?;
        }
        let mut staged = {
            let mut st = self.state.lock().unwrap();
            st.puts.remove(id).ok_or_else(|| Fail("UnknownId", format!("no put or store {id:?}")))?
        };
        // A put's target is a path the worker cannot read, so nothing of it is ever restored (SECRET_HANDLES.md).
        if !matches!(a.get("splice"), None | Some(Value::Null)) {
            return Err(Fail("BadRequest", "splice is for a store's commit; a put is never spliced".into()).into());
        }
        // The hashing and the sync run without the state lock; a failure drops `staged`, which deletes the temp file.
        let sha256 = staged.finish(replace)?;
        Ok(json!({ "id": id, "path": staged.path, "rel": staged.rel, "size": staged.size, "sha256": sha256 }))
    }

    // --- mounts (src/mounts.rs; docs/PROTOCOL.md, "Mounts") ---

    /// Holds a directory for one chat session: refused at, under or above what it must not reach (H2).
    fn mount(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let session = session_of(a)?.to_string();
        let path = req_str(a, "path")?;
        let writable = match req_str(a, "mode")? {
            "rw" => true,
            "ro" => false,
            _ => return fail("BadRequest", "mode is \"rw\" or \"ro\""),
        };
        let uploads = match a.get("uploads") {
            None | Some(Value::Null) => None,
            Some(Value::String(u)) => Some(u.as_str()),
            Some(_) => return fail("BadRequest", "uploads is window-ml-files/<the session's folder>"),
        };
        let create = match a.get("create") {
            None | Some(Value::Null) | Some(Value::Bool(false)) => false,
            Some(Value::Bool(true)) => true,
            Some(_) => return fail("BadRequest", "create is a boolean"),
        };
        let (config, others, id) = {
            let mut st = self.state.lock().unwrap();
            let Some(config) = st.config.clone() else { return fail("NotConfigured", "configure the session first") };
            if st.mounts.len() >= mounts::MAX_MOUNTS {
                return fail("Busy", format!("{} folders are already mounted", mounts::MAX_MOUNTS));
            }
            let others: Vec<Arc<Mount>> = st.mounts.values().filter(|m| m.session == session).cloned().collect();
            let id = format!("m{}", st.next_id);
            st.next_id += 1;
            (config, others, id)
        };
        let home = self.host.home.as_deref().filter(|h| h.is_absolute());
        let limits = mounts::Limits {
            reserved: mounts::RESERVED.iter().map(PathBuf::from).collect(),
            home,
            forbidden: mounts::Limits::forbidden_dirs(home, self.host.owners_dir.as_deref())
                .into_iter()
                .chain(self.host.held_dir.iter().flat_map(|d| [Some(d.clone()), d.canonicalize().ok()]).flatten())
                .collect(),
            roots: &config.roots,
        };
        // A create makes the session's folder in `path`.
        let _lock = match create.then(|| std::fs::File::open(path).ok()).flatten() {
            Some(dir) => {
                let lock = self.ledger.as_ref().and_then(|l| l.lock_starts(false));
                self.not_removed(&dir.into())?;
                lock
            }
            None => None,
        };
        let other_paths: Vec<&Path> = others.iter().map(|m| m.path.as_path()).collect();
        let (m, made) = Mount::open(id.clone(), session, path, writable, uploads, create, &limits, &other_paths)?;
        let mut v = m.json();
        // H14: the session's folder as the mount found it.
        if uploads.is_some() {
            v["listing"] = m.listing();
        }
        let mut st = self.state.lock().unwrap();
        // Checked again under the lock: two mounts may have raced. A refusal here removes the folder the call made.
        if st.mounts.len() >= mounts::MAX_MOUNTS {
            made.undo();
            return fail("Busy", format!("{} folders are already mounted", mounts::MAX_MOUNTS));
        }
        if let Some(o) = st
            .mounts
            .values()
            .find(|o| o.session == m.session && (o.path.starts_with(&m.path) || m.path.starts_with(&o.path)))
        {
            let why = format!("{} overlaps {}, already mounted in this session", m.path.display(), o.path.display());
            made.undo();
            return fail("MountRefused", why);
        }
        let real = m.path.clone();
        st.mounts.insert(id, Arc::new(m));
        drop(st);
        // Only a create writes the exclude line: a remount never does, even after the person removed it.
        if create {
            mounts::exclude_sessions(&real);
        }
        Ok(v)
    }

    /// The mount a request names, if it is the session's and still the folder held (H3).
    fn mount_of(&self, a: &Map<String, Value>) -> Result<Arc<Mount>, Fail> {
        let session = session_of(a)?;
        let id = req_str(a, "mount")?;
        let m = self.state.lock().unwrap().mounts.get(id).filter(|m| m.session == session).cloned();
        // An id of another session reads exactly as one that does not exist.
        let m = m.ok_or_else(|| Fail("UnknownMount", format!("no mount {id:?} in this session")))?;
        m.check()?;
        Ok(m)
    }

    fn unmount(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let session = session_of(a)?;
        let id = req_str(a, "mount")?;
        let mut st = self.state.lock().unwrap();
        if st.mounts.get(id).is_none_or(|m| m.session != session) {
            return fail("UnknownMount", format!("no mount {id:?} in this session"));
        }
        st.mounts.remove(id);
        st.stores.retain(|_, s| s.mount != id);
        Ok(json!({}))
    }

    fn git(&self) -> Git {
        let path = self.state.lock().unwrap().config.as_ref().map(|c| c.path.clone()).unwrap_or_default();
        Git::on(&path)
    }

    fn stat(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let m = self.mount_of(a)?;
        m.stat(req_str(a, "path")?, &self.git())
    }

    fn list(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let m = self.mount_of(a)?;
        let offset = opt_u64(a, "offset")?.unwrap_or(0) as usize;
        let limit = opt_u64(a, "limit")?.unwrap_or(mounts::MAX_LIST as u64) as usize;
        m.list(req_str(a, "path")?, offset, limit)
    }

    fn fetch(&self, a: &Map<String, Value>) -> Result<Value, Refusal> {
        let m = self.mount_of(a)?;
        let basis = Basis::parse(a.get("basis"))?;
        let offset = opt_u64(a, "offset")?.unwrap_or(0);
        let length = opt_u64(a, "length")?.unwrap_or(mounts::MAX_CHUNK);
        let cap = opt_u64(a, "cap")?.unwrap_or(mounts::MAX_CAP).min(mounts::MAX_CAP);
        m.fetch(req_str(a, "path")?, basis.as_ref(), offset, length, cap)
    }

    /// Checks a whole-file write and holds its directory; the bytes come through `write`, as a put's do.
    fn store(&self, a: &Map<String, Value>) -> Result<Value, Refusal> {
        let m = self.mount_of(a)?;
        let size = opt_u64(a, "size")?.ok_or_else(|| Fail("BadRequest", "size is a non-negative integer".into()))?;
        let basis = Basis::parse(a.get("basis"))?;
        let cap = opt_u64(a, "cap")?.unwrap_or(mounts::MAX_CAP).min(mounts::MAX_CAP);
        let rel = req_str(a, "path")?;
        let attach = match a.get("attach") {
            None | Some(Value::Null) | Some(Value::Bool(false)) => false,
            Some(Value::Bool(true)) => true,
            Some(_) => return Err(Fail("BadRequest", "attach is a boolean".into()).into()),
        };
        let id = {
            let mut st = self.state.lock().unwrap();
            st.sweep();
            if st.pending.len() + st.puts.len() + st.stores.len() >= MAX_PENDING {
                return Err(Fail("Busy", format!("{MAX_PENDING} calls already wait for a verdict")).into());
            }
            let id = format!("s{}", st.next_id);
            st.next_id += 1;
            id
        };
        let _lock = self.not_alone(std::slice::from_ref(&m.path))?;
        let stored = m.store(
            rel,
            mounts::Storing { size, judged: basis, cap, id: &id, gate: &|d| self.not_removed(d) },
            attach,
        )?;
        self.state.lock().unwrap().stores.insert(id.clone(), stored);
        Ok(json!({ "id": id, "mount": m.id, "path": rel, "size": size, "expiresInMs": PENDING_TTL.as_millis() as u64 }))
    }

    /// The commit of a store: its mount must still be held and the target still what was judged (H8). With a
    /// `splice`, the parts are restored from the target as read at this commit (SECRET_HANDLES.md, ruling 100), and the
    /// answer's `size` and `sha256` are those of the bytes that landed. The store is gone afterwards, whatever the
    /// outcome, except a commit short of the size.
    fn commit_store(&self, id: &str, splice: Option<&Value>) -> Result<Value, Refusal> {
        let into: Vec<PathBuf> = {
            let st = self.state.lock().unwrap();
            st.stores.get(id).and_then(|s| st.mounts.get(&s.mount)).map(|m| m.path.clone()).into_iter().collect()
        };
        let _lock = self.not_alone(&into)?;
        if let Some(dir) = self.staged_dir(id)? {
            self.not_removed(&dir)?;
        }
        let mut stored = {
            let mut st = self.state.lock().unwrap();
            match st.stores.get(id) {
                None => return Err(Fail("UnknownId", format!("no put or store {id:?}")).into()),
                Some(s) if s.staged.received != s.staged.size => {
                    let (r, n) = (s.staged.received, s.staged.size);
                    return Err(Fail("BadRequest", format!("{r} of the declared {n} bytes arrived")).into());
                }
                Some(_) => {}
            }
            let s = st.stores.remove(id).expect("just found");
            match st.mounts.get(&s.mount) {
                Some(m) if m.session == s.session => m.check()?,
                _ => return Err(Fail("UnknownMount", format!("no mount {:?} in this session", s.mount)).into()),
            }
            s
        };
        let (sha256, size) = match Splice::parse(splice, stored.staged.size)? {
            None => (stored.commit()?, stored.staged.size),
            Some(sp) => stored.commit_spliced(&sp)?,
        };
        Ok(json!({ "id": id, "mount": stored.mount, "path": stored.rel, "size": size, "sha256": sha256 }))
    }

    fn remove(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let m = self.mount_of(a)?;
        let _lock = self.not_alone(std::slice::from_ref(&m.path))?;
        m.remove(req_str(a, "path")?, Basis::parse(a.get("basis"))?.as_ref(), &|d| self.not_removed(d))
    }

    fn rename(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let m = self.mount_of(a)?;
        let _lock = self.not_alone(std::slice::from_ref(&m.path))?;
        m.rename(req_str(a, "from")?, req_str(a, "to")?, Basis::parse(a.get("basis"))?.as_ref(), &|d| {
            self.not_removed(d)
        })
    }

    fn cancel(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let id = req_str(a, "id")?;
        match self.state.lock().unwrap().running.get(id) {
            Some(c) => {
                c.cancel.notify_one();
                Ok(json!({ "signalled": true }))
            }
            None => fail("UnknownId", format!("no running call {id:?}")),
        }
    }

    /// The latest output of a call of this session that is still running: the last `bytes` kept of each stream so far.
    fn peek(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let id = req_str(a, "id")?;
        let bytes = opt_u64(a, "bytes")?.unwrap_or(DEFAULT_PEEK);
        if bytes == 0 {
            return fail("BadRequest", "bytes is a positive integer");
        }
        let bytes = bytes.min(MAX_READ);
        // Cloned out so no file is read under the state lock.
        let lives = match self.state.lock().unwrap().running.get(id) {
            Some(c) => c.lives.clone(),
            None => return fail("UnknownId", format!("no running call {id:?}")),
        };
        let (out, err) = (lives.as_ref().and_then(|l| l.stdout.as_ref()), lives.as_ref().map(|l| &l.stderr));
        // MAX_READ is the budget of the WHOLE answer, both streams together: two full streams as base64 would pass the
        // 1 MiB message limit (PROTOCOL.md, "peek"). What one stream does not use, the other may.
        let want = |l: Option<&Arc<Live>>| l.map_or(0, |l| bytes.min(l.kept()));
        let (out_bytes, err_bytes) = split_peek_budget(want(out), want(err), MAX_READ);
        let stream = |l: Option<&Arc<Live>>, n: u64| -> Result<Value, Fail> {
            let Some(l) = l else { return Ok(Value::Null) };
            let (data, size, truncated) = self.host.store.peek_tail(l, n).map_err(|e| Fail("Failed", e.to_string()))?;
            Ok(json!({ "size": size, "truncated": truncated,
                       "data": { "$bytes": base64::engine::general_purpose::STANDARD.encode(&data) } }))
        };
        Ok(json!({ "id": id, "stdout": stream(out, out_bytes)?, "stderr": stream(err, err_bytes)? }))
    }

    fn read(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let ptr = req_str(a, "ptr")?;
        let offset = opt_u64(a, "offset")?.unwrap_or(0);
        let length = opt_u64(a, "length")?.unwrap_or(MAX_READ);
        match self.host.store.read(ptr, offset, length) {
            None => fail("UnknownPtr", format!("no held output {ptr:?}")),
            Some(Err(e)) => fail("Failed", e.to_string()),
            Some(Ok((bytes, size, eof))) => Ok(json!({
                "ptr": ptr, "offset": offset.min(size), "length": bytes.len(), "size": size, "eof": eof,
                "data": { "$bytes": base64::engine::general_purpose::STANDARD.encode(&bytes) },
            })),
        }
    }

    fn release(&self, a: &Map<String, Value>) -> Result<Value, Fail> {
        let ptr = req_str(a, "ptr")?;
        if self.host.store.release(ptr) { Ok(json!({})) } else { fail("UnknownPtr", format!("no held output {ptr:?}")) }
    }
}

/// `facts.program`: the file the call names and, when that is a launcher, `runs`, the file it stands for. The fingerprint
/// is the file's that runs, and a program either of whose files lies in a root is in one.
fn program_fact(program: &Path, runs: Option<&Path>, roots: &[PathBuf]) -> Value {
    let file = runs.unwrap_or(program);
    let in_root = facts::in_roots(program, roots) || facts::in_roots(file, roots);
    let mut v = json!({ "path": program, "inRoot": in_root, "fingerprint": facts::fingerprint(file) });
    if let Some(r) = runs {
        v["runs"] = json!(r);
    }
    v
}

/// What `done` says of a `git worktree remove` that ended with exit 0 while its folder is still there.
fn folder_left(folder: &Path, entry_gone: bool) -> String {
    let unlisted = if entry_gone { ", and git no longer lists it as a worktree" } else { "" };
    let folder = gitconfig::shown_path(folder);
    format!("git ended with exit 0 and left the worktree's folder {folder}: it was not removed{unlisted}")
}

/// The `done` event for an ended call. A sandboxed call whose wrapper refused to start its program reports
/// `SandboxFailed`: the program never ran. `envelope` is the scope the host APPLIED (today's floor when the
/// worker sent none). `protectedChanged` is what changed among the roots' protected names during the call, `[]` when
/// nothing ([`tripwire`]): reported, never reverted, and never attributed to this call alone; cut at
/// [`tripwire::MAX_CHANGES`] with `protectedChangedTruncated: true`.
fn done_event(
    id: &str,
    o: Outcome,
    sandboxed: bool,
    envelope: Envelope,
    changed: &tripwire::Report,
    store: &Store,
) -> Value {
    let stream = |c: &runner::Captured| match c {
        Ok((ptr, h)) => json!({ "ptr": ptr, "size": h.size, "sha256": h.sha256, "truncated": h.truncated }),
        Err(e) => json!({ "error": e }),
    };
    let mut v = json!({
        "event": "done", "id": id,
        "code": o.code, "signal": o.signal,
        "ok": o.code == Some(0),
        "timedOut": o.timed_out, "cancelled": o.cancelled, "durationMs": o.duration_ms,
        "killed": o.killed, "peakFootprint": o.peak_footprint, "memoryBound": o.memory_bound, "cpuMs": o.cpu_ms,
        "envelope": envelope.json(),
        "protectedChanged": changed.json(),
        "stdout": o.stdout.as_ref().map_or_else(|| json!({ "piped": true }), stream), "stderr": stream(&o.stderr),
    });
    if changed.truncated {
        v["protectedChangedTruncated"] = json!(true);
    }
    if sandboxed && sandbox_refused(&o, store) {
        v["ok"] = json!(false);
        v["error"] = json!({ "code": "SandboxFailed", "message": "the OS sandbox did not start the program" });
    }
    v
}

/// A call's `diff` (H13): the second snapshot compared with the first, its body held as output is (cut at `cap`), and
/// the summary line. `(null, reason)` when either snapshot could not be taken.
async fn diff_of(snap: CallSnap, cap: u64, store: &Store) -> (Value, Option<String>) {
    let report = tokio::task::spawn_blocking(move || match &mut *snap.lock().unwrap() {
        Ok(s) => s.report(usize::try_from(cap).unwrap_or(usize::MAX)),
        Err(e) => Err(e.clone()),
    })
    .await
    .unwrap_or_else(|e| Err(format!("the snapshot failed: {e}")));
    let r = match report {
        Ok(r) => r,
        Err(e) => return (Value::Null, Some(e)),
    };
    match store.capture(&r.body[..], cap, None).await {
        Ok((ptr, h)) => (
            json!({ "ptr": ptr, "size": h.size, "sha256": h.sha256, "truncated": h.truncated || r.truncated,
                    "summary": r.summary, "fromHead": r.from_head }),
            None,
        ),
        Err(e) => (Value::Null, Some(format!("the diff could not be held: {e}"))),
    }
}

/// H6: `attach` is an argument of `store` alone. `spawn`, `put` and `write` refuse it, so the one write into
/// `attached/` is a store the worker sent, never a request a program under `ml.sh` shaped.
fn no_attach(a: &Map<String, Value>) -> Result<(), Fail> {
    if a.contains_key("attach") { fail("BadRequest", "attach is an argument of store only") } else { Ok(()) }
}

/// What is sent instead of a message past the 1 MiB native limit. An answer becomes a `TooLarge` error for its `seq`
/// (one echoing a huge argv). An event keeps its shape, so the client still matches it by `id`: a `done` first drops
/// `protectedChanged` (the one list that grows with the disk, then absent: unknown), then empties `listing` with
/// `truncatedBy: "bytes"`, and if it is still too large, keeps only its identity and says `TooLarge`.
fn too_large(msg: &Value) -> Value {
    let err = |what: &str| json!({ "code": "TooLarge", "message": format!("the {what} exceeds the 1 MiB native message limit") });
    if msg.get("event").is_none() {
        return json!({ "seq": msg.get("seq"), "error": err("answer") });
    }
    let mut slim = msg.clone();
    if let Some(o) = slim.as_object_mut() {
        o.remove("protectedChanged");
        o.remove("protectedChangedTruncated");
    }
    let fits = |v: &Value| serde_json::to_vec(v).map_or(usize::MAX, |b| b.len()) <= MAX_OUT;
    if fits(&slim) {
        return slim;
    }
    // Then the session folder's listing (H14) is cut to nothing, which the worker reads as a listing too large to sync.
    if let Some(l) = slim.get_mut("listing").filter(|l| l.get("entries").is_some()) {
        *l = json!({ "entries": [], "truncated": true, "truncatedBy": "bytes" });
        if fits(&slim) {
            return slim;
        }
    }
    json!({ "event": msg["event"], "id": msg["id"], "ok": false, "error": err("event") })
}

/// The optional `envelope` of `start`. Absent is today's floor; a malformed one is `BadRequest`, never
/// a silent fallback to today (an unknown key, a wrong type or a wrong value all refuse the call).
fn parse_envelope(v: Option<&Value>) -> Result<Option<Envelope>, Fail> {
    let Some(v) = v else { return Ok(None) };
    let Some(o) = v.as_object() else {
        return fail("BadRequest", "envelope is an object with write and exec");
    };
    for k in o.keys() {
        if k != "write" && k != "exec" {
            return fail("BadRequest", format!("envelope has an unknown key {k:?}"));
        }
    }
    let Some(w) = o.get("write").and_then(Value::as_str) else {
        return fail("BadRequest", "envelope.write is \"none\" or \"roots\"");
    };
    let Some(e) = o.get("exec").and_then(Value::as_str) else {
        return fail("BadRequest", "envelope.exec is \"any\" or \"program-only\"");
    };
    let Some(write) = WriteScope::parse(w) else {
        return fail("BadRequest", format!("envelope.write {w:?} is \"none\" or \"roots\""));
    };
    let program_only = match e {
        "any" => false,
        "program-only" => true,
        _ => return fail("BadRequest", format!("envelope.exec {e:?} is \"any\" or \"program-only\"")),
    };
    Ok(Some(Envelope { write, program_only, profile: None }))
}

/// Whether `start` asks for the grant. The worker names the kind and nothing else: anything more is `BadRequest`.
fn parse_grant(v: Option<&Value>) -> Result<bool, Fail> {
    let Some(v) = v else { return Ok(false) };
    match v.as_object() {
        Some(o) if o.len() == 1 && o.get("kind").and_then(Value::as_str) == Some(grant::KIND) => Ok(true),
        _ => fail("BadRequest", format!("grant is {{ \"kind\": {:?} }}", grant::KIND)),
    }
}

/// The envelope a call runs under: the worker's, or for a credentialed call the worker's write scope with exec always
/// program-only and its profile named, so `done` reports what was applied.
fn applied_envelope(p: &Pending) -> Option<Envelope> {
    let Some(g) = &p.credential else { return p.envelope };
    let e = p.envelope.unwrap_or_else(Envelope::today);
    Some(Envelope { write: e.write, program_only: true, profile: Some(g.provider.profile) })
}

/// The optional `envelopes` of `pipe`: one per id, each `null` (that stage keeps today's floor) or an
/// envelope object. Present means the array is exactly as long as `ids`.
fn parse_envelopes(v: Option<&Value>, n: usize) -> Result<Vec<Option<Envelope>>, Fail> {
    let Some(v) = v else { return Ok(vec![None; n]) };
    let Some(xs) = v.as_array() else {
        return fail("BadRequest", "envelopes is an array of envelopes or nulls");
    };
    if xs.len() != n {
        return fail("BadRequest", format!("envelopes has {} entries for {n} ids", xs.len()));
    }
    xs.iter().map(|x| if x.is_null() { Ok(None) } else { parse_envelope(Some(x)) }).collect()
}

/// The wrapper's own failure: `sandbox-exec` exits 65 or 71 with `sandbox-exec:` first on stderr; `bwrap` exits 1 with
/// `bwrap:`; the Landlock shim `wmlhost exec-under` exits 2 with `wmlhost exec-under:` (a ruleset it cannot fully
/// enforce). A program could print the same to fake its own failure, which costs it nothing it did not have.
fn sandbox_refused(o: &Outcome, store: &Store) -> bool {
    let Ok((ptr, _)) = &o.stderr else { return false };
    let Some(Ok((head, _, _))) = store.read(ptr, 0, 32) else { return false };
    sandbox_refusal(o.code, &head)
}

/// The (exit code, stderr head) pairs that mean the sandbox refused to start the program. Kept pure so
/// the shape `exec-under` speaks is pinned by a test that does not need a whole call.
fn sandbox_refusal(code: Option<i32>, head: &[u8]) -> bool {
    match code {
        Some(65) | Some(71) => head.starts_with(b"sandbox-exec:"),
        Some(1) => head.starts_with(b"bwrap:"),
        Some(2) => head.starts_with(b"wmlhost exec-under:"),
        _ => false,
    }
}

fn error_msg(seq: Value, code: &str, message: &str) -> Value {
    json!({ "seq": seq, "error": { "code": code, "message": message } })
}

fn string_array(v: Option<&Value>) -> Option<Vec<String>> {
    v?.as_array()?.iter().map(|x| x.as_str().map(String::from)).collect()
}

/// The chat session a mount call speaks for: the worker's stamp, never the cell's (FILE_ATTACHMENTS.md, H3).
/// `/files` or a path under it, as the uploads folder `dir` names it: `None` for any other argument. The rest must pass
/// the mount-relative path rule (H2), so `/files/../x` is refused, never resolved; a trailing `/` is kept.
fn files_to(given: &str, dir: &Path) -> Result<Option<String>, Fail> {
    let rest = match given.strip_prefix("/files") {
        Some("") => "",
        Some(r) if r.starts_with('/') => &r[1..],
        _ => return Ok(None),
    };
    let inner = rest.strip_suffix('/').unwrap_or(rest);
    mounts::rel_parts(inner, true).map_err(|Fail(_, m)| Fail("BadRequest", format!("{given}: {m}")))?;
    let mut to = if inner.is_empty() { dir.to_path_buf() } else { dir.join(inner) }.to_string_lossy().into_owned();
    if rest.ends_with('/') {
        to.push('/');
    }
    Ok(Some(to))
}

/// `spawn.hideList`: the person's hiding rules in ascending precedence, each `{ id, effect, pattern }` compiled as the
/// extension does, a refused one `BadRequest` naming its id. A `/files/…` pattern names the uploads folder of the mount
/// `files` names, and without `files` it holds nothing and is left out.
fn hide_entries(v: Option<&Value>, files: Option<&Path>) -> Result<Vec<hide_list::Entry>, Fail> {
    const SHAPE: &str = "hideList is an array of {id, effect, pattern}";
    let Some(v) = v else { return Ok(vec![]) };
    let Value::Array(xs) = v else { return fail("BadRequest", SHAPE) };
    // A session's scope and the global one, each at most ENTRIES_MAX.
    if xs.len() > 2 * hide_list::ENTRIES_MAX {
        return fail("BadRequest", format!("hideList holds at most {} entries", 2 * hide_list::ENTRIES_MAX));
    }
    let mut out = Vec::with_capacity(xs.len());
    for x in xs {
        let Some(o) = x.as_object().filter(|o| o.len() == 3) else { return fail("BadRequest", SHAPE) };
        let (Some(Value::String(id)), Some(Value::String(effect)), Some(Value::String(pattern))) =
            (o.get("id"), o.get("effect"), o.get("pattern"))
        else {
            return fail("BadRequest", SHAPE);
        };
        if id.is_empty() || id.len() > 256 {
            return fail("BadRequest", "hideList[].id is a string of 1..=256 bytes");
        }
        let effect = match effect.as_str() {
            "hide" => Effect::Hide,
            "show" => Effect::Show,
            _ => return fail("BadRequest", format!("hideList entry {id:?}: effect is \"hide\" or \"show\"")),
        };
        let mut e = hide_list::Entry::new(id, effect, pattern)
            .map_err(|why| Fail("BadRequest", format!("hideList entry {id:?}: {why}")))?;
        match (e.pattern.rebase("files", Path::new("/")), files) {
            (None, _) => {}
            (Some(_), None) => continue,
            (Some(_), Some(dir)) => e.pattern = e.pattern.rebase("files", dir).expect("it starts with /files"),
        }
        out.push(e);
    }
    Ok(out)
}

fn session_of(a: &Map<String, Value>) -> Result<&str, Fail> {
    match a.get("session").and_then(Value::as_str) {
        Some(s) if !s.is_empty() && s.len() <= mounts::MAX_SESSION => Ok(s),
        _ => fail("BadRequest", format!("session is a string of 1..={} bytes", mounts::MAX_SESSION)),
    }
}

fn req_str<'a>(a: &'a Map<String, Value>, k: &str) -> Result<&'a str, Fail> {
    a.get(k).and_then(Value::as_str).ok_or_else(|| Fail("BadRequest", format!("{k} is a string")))
}

/// What `peek` returns of each stream when `bytes` is not given.
const DEFAULT_PEEK: u64 = 4096;

/// How many of the last bytes of each stream one `peek` answer carries, when stdout wants `a` and stderr `b`: both in
/// full when they fit in `budget` together, else each at least half the budget, and what one leaves unused to the other.
fn split_peek_budget(a: u64, b: u64, budget: u64) -> (u64, u64) {
    if a + b <= budget {
        return (a, b);
    }
    let half = budget / 2;
    let a = a.min(budget - b.min(half));
    (a, b.min(budget - a))
}

fn opt_u64(a: &Map<String, Value>, k: &str) -> Result<Option<u64>, Fail> {
    match a.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| Fail("BadRequest", format!("{k} is a non-negative integer"))),
    }
}

fn opt_bool(a: &Map<String, Value>, k: &str) -> Result<Option<bool>, Fail> {
    match a.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => fail("BadRequest", format!("{k} is a boolean")),
    }
}

/// The `repo` fact: the work tree, the reasons its config runs code, and its remotes by name, host and canonical
/// target, or `null` with `remotesWhy` (PROTOCOL.md, "spawn"). No remote URL is ever in it.
fn repo_fact(r: &gitconfig::RepoConfig) -> Value {
    match &r.remotes {
        Ok(list) => json!({ "root": r.root, "reasons": r.reasons,
            "remotes": list.iter().map(|m| json!({ "name": m.name, "host": m.host, "target": m.target })).collect::<Vec<_>>() }),
        Err(why) => json!({ "root": r.root, "reasons": r.reasons, "remotes": null, "remotesWhy": why }),
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn the_peek_budget_is_shared_and_what_one_stream_leaves_goes_to_the_other() {
        assert_eq!(split_peek_budget(10, 20, 100), (10, 20));
        assert_eq!(split_peek_budget(100, 100, 100), (50, 50));
        assert_eq!(split_peek_budget(5, 100, 100), (5, 95));
        assert_eq!(split_peek_budget(100, 5, 100), (95, 5));
        assert_eq!(split_peek_budget(0, 200, 100), (0, 100));
        assert_eq!(split_peek_budget(70, 40, 100), (60, 40));
        for (a, b) in [(1u64, 1u64), (99, 99), (51, 50), (0, 0), (100, 0)] {
            let (x, y) = split_peek_budget(a, b, 100);
            assert!(x + y <= 100 && x <= a && y <= b, "{a},{b} -> {x},{y}");
        }
    }
    use super::*;
    use serde_json::Value;

    // --- the session's memory of held files: a pipe's stages fold in together, held winning ---

    #[test]
    fn a_pipe_keeps_a_file_one_stage_held_and_another_showed_whatever_the_order_of_its_stages() {
        let d = tempfile::tempdir().unwrap();
        let f = |ino: u64| held::File { dev: 1, ino, root: d.path().to_path_buf() };
        let inodes = |m: &held::Memory| m.inodes();
        let plain = || Recall { held: vec![f(7)], ..Default::default() };
        let both_shown = || Recall { shown: [(1, 7), (1, 9)].into(), ..Default::default() };
        for order in [vec![plain(), both_shown()], vec![both_shown(), plain()]] {
            let mut memory = held::Memory { files: vec![f(9)], links: vec![] };
            apply_recalls(&mut memory, &order);
            assert_eq!(inodes(&memory), [(1, 7)].into(), "held wins over a show; a show with no hold forgets");
        }
        // Alone, the show forgets what it released; alone, the hold records.
        let mut memory = held::Memory { files: vec![f(7)], links: vec![] };
        apply_recalls(&mut memory, &[both_shown()]);
        assert!(memory.files.is_empty());
        apply_recalls(&mut memory, &[plain()]);
        assert_eq!(inodes(&memory), [(1, 7)].into());
    }

    // --- a grant: one call at a time is still to make an entry of one name ---

    #[test]
    fn an_entry_given_to_a_call_that_has_not_made_it_is_not_given_again() {
        let d = tempfile::tempdir().unwrap();
        let trees = d.path().join("worktrees");
        std::fs::create_dir(&trees).unwrap();
        let (a, b) = (d.path().join("a/wt"), d.path().join("b/wt"));
        let mut given = Given::new();
        let first = free_entry(&given, &trees, &a).unwrap();
        assert_eq!(first, trees.join("wt"));
        given.insert(first.clone(), true);
        assert_eq!(free_entry(&given, &trees, &b), None, "the first call is still to make it");
        std::fs::create_dir(&first).unwrap();
        assert_eq!(free_entry(&given, &trees, &b), Some(trees.join("wt1")), "it made it, and git takes the next name");
        std::fs::remove_dir(&first).unwrap();
        given.insert(first.clone(), false);
        assert_eq!(free_entry(&given, &trees, &b), Some(first), "it ended without it");
    }

    #[test]
    fn a_grant_is_its_kind_and_nothing_else() {
        assert!(matches!(parse_grant(None), Ok(false)));
        assert!(matches!(parse_grant(Some(&json!({ "kind": "git-worktree" }))), Ok(true)));
        for v in [
            json!(null),
            json!(true),
            json!("git-worktree"),
            json!([]),
            json!({}),
            json!({ "kind": "git" }),
            json!({ "kind": ["git-worktree"] }),
            json!({ "kind": "git-worktree", "path": "/x" }),
        ] {
            assert!(matches!(parse_grant(Some(&v)), Err(Fail("BadRequest", _))), "{v}");
        }
    }

    // --- register over the hub: refused before anything is looked at ---

    /// One call to a fresh session of `transport`, over an in-memory pipe; its answer.
    async fn one_call(transport: Transport, call: Value) -> Value {
        let dir = tempfile::tempdir().unwrap();
        let host = Host {
            sandbox: Availability { kind: None, program: None, available: false, reason: None, landlock_abi: None },
            secrets: Box::new(NoSecrets),
            store: Arc::new(Store::create(dir.path()).unwrap()),
            host_env: Box::new(|_| None),
            owners_dir: Some(dir.path().join("owners")),
            held_dir: None,
            warden: None,
            transport,
            home: None,
        };
        let (mut to_host, host_in) = tokio::io::duplex(1 << 20);
        let (host_out, mut from_host) = tokio::io::duplex(1 << 20);
        let served = tokio::spawn(serve(host_in, host_out, host));
        framing::write_frame(&mut to_host, &serde_json::to_vec(&call).unwrap()).await.unwrap();
        let body = framing::read_frame(&mut from_host).await.unwrap().unwrap();
        drop(to_host);
        let _ = served.await;
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn register_over_the_hub_is_refused_with_reason_scope_and_answered_natively() {
        let hub = Transport::Hub {
            roots: None,
            callers: 1,
            revocations_since: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            events: false,
        };
        // pgid 1 would be BadRequest if the arguments were read: the refusal comes first.
        let call = json!({ "seq": 1, "call": "register", "args": { "pgid": 1, "owner": { "session": "s" } } });
        let v = one_call(hub.clone(), call.clone()).await;
        assert_eq!(
            (v["error"]["code"].as_str(), v["error"]["reason"].as_str()),
            (Some("Refused"), Some("scope")),
            "{v}"
        );
        let v = one_call(Transport::Native, call).await;
        assert_eq!(v["error"]["code"], "BadRequest", "natively the arguments are read: {v}");
        let hello = one_call(hub, json!({ "seq": 2, "call": "hello" })).await;
        assert_eq!(hello["value"]["owners"]["register"], false, "{hello}");
    }

    #[tokio::test]
    async fn put_write_and_commit_over_the_hub_are_refused_with_reason_scope_before_their_arguments_are_read() {
        let hub = Transport::Hub {
            roots: None,
            callers: 1,
            revocations_since: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            events: false,
        };
        for name in ["put", "write", "commit"] {
            // No arguments at all: natively that is BadRequest, so a Refused proves the refusal came first.
            let call = json!({ "seq": 1, "call": name, "args": {} });
            let v = one_call(hub.clone(), call.clone()).await;
            assert_eq!(
                (v["error"]["code"].as_str(), v["error"]["reason"].as_str()),
                (Some("Refused"), Some("scope")),
                "{name}: {v}"
            );
            let v = one_call(Transport::Native, call).await;
            assert_ne!(v["error"]["code"], "Refused", "{name} natively reads its arguments: {v}");
        }
        // Not offered where it is refused, as `register` is not.
        let hello = one_call(hub.clone(), json!({ "seq": 2, "call": "hello" })).await;
        assert!(hello["value"]["put"].is_null(), "{hello}");
        let hello = one_call(Transport::Native, json!({ "seq": 2, "call": "hello" })).await;
        assert_eq!(hello["value"]["put"]["max"], put::MAX_PUT, "{hello}");
        assert_eq!(hello["value"]["splice"]["max"], mounts::DIFF_CAP, "{hello}");
        let hello = one_call(hub, json!({ "seq": 3, "call": "hello" })).await;
        assert!(hello["value"]["splice"].is_null(), "the splice is a mount's, and a mount is native-only: {hello}");
        assert_eq!(hello["value"]["listing"], json!(false), "the listing is a mount's, so native-only: {hello}");
        assert_eq!(hello["value"]["basisStrings"], json!(false), "no basis travels over the hub: {hello}");
        let hello = one_call(Transport::Native, json!({ "seq": 4, "call": "hello" })).await;
        assert_eq!(hello["value"]["listing"], json!(true), "{hello}");
        assert_eq!(hello["value"]["basisStrings"], json!(true), "{hello}");
    }

    // --- `/files` in a spawn: the flag that tells the worker it maps, and the one transport it is false for ---

    /// `hello.filesArgv` says the host maps `/files` (window-ml FILE_ATTACHMENTS.md H9, H15). The worker sends
    /// `spawn.files` only when it reads true, so a connection told false must be one that could never honor it: over the
    /// hub nothing can be mounted, and `mount` is refused there before its arguments are read.
    #[tokio::test]
    async fn files_argv_is_offered_exactly_where_a_mount_can_be_held_and_mount_is_refused_over_the_hub() {
        let hub = Transport::Hub {
            roots: None,
            callers: 1,
            revocations_since: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            events: false,
        };
        let hello = one_call(hub.clone(), json!({ "seq": 1, "call": "hello" })).await;
        assert_eq!(
            (hello["value"]["filesArgv"].clone(), hello["value"]["mounts"].clone()),
            (json!(false), json!(false)),
            "a hub session is told the host maps /files and holds mounts: {hello}"
        );
        // No arguments at all: natively that is BadRequest, so a Refused proves the refusal came first.
        let v = one_call(hub, json!({ "seq": 1, "call": "mount", "args": {} })).await;
        assert_eq!(
            (v["error"]["code"].as_str(), v["error"]["reason"].as_str()),
            (Some("Refused"), Some("scope")),
            "a hub caller could mount a folder: {v}"
        );
        // And the transport that does hold mounts is told so, which is the flag the worker reads.
        let hello = one_call(Transport::Native, json!({ "seq": 1, "call": "hello" })).await;
        assert_eq!(
            (hello["value"]["filesArgv"].clone(), hello["value"]["mounts"].clone()),
            (json!(true), json!(true)),
            "{hello}"
        );
    }

    #[test]
    fn a_put_past_its_ttl_is_swept_and_its_temp_file_goes_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().canonicalize().unwrap();
        let mut st = State {
            config: None,
            pending: HashMap::new(),
            puts: HashMap::new(),
            mounts: HashMap::new(),
            stores: HashMap::new(),
            running: HashMap::new(),
            next_id: 1,
            warden: false,
            closed: false,
            held: held::Memory::default(),
            given: Given::new(),
        };
        let mk = |id: &str| {
            let fd = put::open_parent(&real).unwrap();
            let mut s = Staged::new(fd, id, id, 1, real.join(id), real.clone(), id.into());
            s.append(0, b"x", 4).unwrap();
            s
        };
        let mut old = mk("old");
        old.created = Instant::now() - PENDING_TTL - Duration::from_secs(1);
        st.puts.insert("p1".into(), old);
        st.puts.insert("p2".into(), mk("fresh"));
        let temps = |d: &Path| std::fs::read_dir(d).unwrap().count();
        assert_eq!(temps(&real), 2);
        st.sweep();
        assert_eq!(st.puts.keys().collect::<Vec<_>>(), ["p2"]);
        assert_eq!(temps(&real), 1, "the expired put's temp file is deleted");
    }

    // --- a message past the native limit ---

    #[test]
    fn an_oversized_done_keeps_its_id_and_drops_only_the_protected_list() {
        let big: Vec<_> = (0..20_000)
            .map(|i| json!({ "root": "/r", "name": format!(".git/hooks/h{i:06}"), "change": "created" }))
            .collect();
        let done = json!({ "event": "done", "id": "c7", "code": 0, "ok": true, "protectedChanged": big, "protectedChangedTruncated": true });
        assert!(serde_json::to_vec(&done).unwrap().len() > MAX_OUT);
        let slim = too_large(&done);
        assert_eq!(
            (&slim["event"], &slim["id"], &slim["code"], &slim["ok"]),
            (&json!("done"), &json!("c7"), &json!(0), &json!(true))
        );
        assert!(slim.get("protectedChanged").is_none(), "absent: unknown, never a cut list that reads as complete");
        assert!(slim.get("protectedChangedTruncated").is_none());
        // Still too large without it: only its identity, and why.
        let huge = json!({ "event": "done", "id": "c8", "stdout": { "error": "x".repeat(MAX_OUT + 1) } });
        assert_eq!(
            too_large(&huge),
            json!({ "event": "done", "id": "c8", "ok": false,
            "error": { "code": "TooLarge", "message": "the event exceeds the 1 MiB native message limit" } })
        );
        // An answer is still an error for its seq.
        assert_eq!(too_large(&json!({ "seq": 4, "value": "x" }))["seq"], json!(4));
    }

    #[test]
    fn an_oversized_done_empties_its_listing_before_it_loses_everything_else() {
        let pad = "x".repeat(MAX_OUT / 2);
        let listing = json!({ "entries": [{ "path": pad }], "truncated": false });
        let done = json!({ "event": "done", "id": "c9", "code": 0, "ok": true, "stdout": { "error": pad },
                           "protectedChanged": [], "listing": listing });
        assert!(serde_json::to_vec(&done).unwrap().len() > MAX_OUT);
        let slim = too_large(&done);
        assert_eq!(slim["listing"], json!({ "entries": [], "truncated": true, "truncatedBy": "bytes" }));
        assert_eq!((&slim["id"], &slim["code"], &slim["ok"]), (&json!("c9"), &json!(0), &json!(true)));
        // A listing that is an error is left as it is; the done is then too large and keeps only its identity.
        let mut gone = done.clone();
        gone["listing"] = json!({ "error": { "code": "FolderGone", "message": pad } });
        assert_eq!(too_large(&gone)["error"]["code"], json!("TooLarge"));
    }

    // --- `facts.program`: the file named, and the file that runs when it is a launcher ---

    #[test]
    fn a_launchers_fact_names_both_files_and_fingerprints_the_one_that_runs() {
        let d = tempfile::tempdir().unwrap();
        let (named, runs) = (d.path().join("named"), d.path().join("dev/runs"));
        std::fs::create_dir(d.path().join("dev")).unwrap();
        std::fs::write(&named, "a").unwrap();
        std::fs::write(&runs, "bb").unwrap();
        let v = program_fact(&named, None, &[]);
        assert_eq!(v, json!({ "path": named, "inRoot": false, "fingerprint": facts::fingerprint(&named) }));
        let v = program_fact(&named, Some(&runs), &[]);
        let print = facts::fingerprint(&runs);
        assert_eq!(v, json!({ "path": named, "runs": runs, "inRoot": false, "fingerprint": print }));
        // A git in a root is the repository's, whatever starts it.
        assert_eq!(program_fact(&named, Some(&runs), &[d.path().join("dev")])["inRoot"], true);
    }

    // --- what a `git worktree remove` that left its folder is told ---

    #[test]
    fn the_folder_a_remove_left_is_named_escaped_and_bounded() {
        let said = |p: &str, gone: bool| folder_left(Path::new(p), gone);
        let end = ": it was not removed, and git no longer lists it as a worktree";
        let start = "git ended with exit 0 and left the worktree's folder ";
        assert_eq!(said("/r/a\nb\u{1b}[1m", true), format!("{start}/r/a?b?[1m{end}"));
        let long = format!("/r/{}", "x".repeat(253));
        assert_eq!(said(&long, true), format!("{start}{long}{end}"), "256 characters are whole");
        assert_eq!(said(&format!("{long}y"), true), format!("{start}{long}…{end}"));
        assert_eq!(said(&format!("{long}y"), false), format!("{start}{long}…: it was not removed"));
    }

    // --- what counts as the sandbox refusing to start the program ---

    #[test]
    fn an_exec_under_failure_is_a_sandbox_refusal() {
        assert!(sandbox_refusal(Some(2), b"wmlhost exec-under: bad ruleset: ..."));
        assert!(!sandbox_refusal(Some(2), b"ls: cannot access 'x'"), "the program's own exit 2 is not a refusal");
        assert!(!sandbox_refusal(Some(2), b""), "no stderr is not a refusal");
        assert!(sandbox_refusal(Some(1), b"bwrap: ..."));
        assert!(sandbox_refusal(Some(65), b"sandbox-exec: ..."));
        assert!(!sandbox_refusal(Some(0), b"wmlhost exec-under: ..."), "exit 0 is the program finishing");
    }
}
