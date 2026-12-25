//! The window's brain. It lives on the UI thread and owns every decision; the .slint files only
//! lay out and draw. Everything that touches the disk (opening, reading checksum files and
//! signatures, hashing, Windows' signature check, listing folders, writing SHA256SUMS) runs on
//! other threads and comes back as messages through one channel: the app wakes the event loop
//! for each batch, the window tests drain it themselves (`settle`). Newest wins: every job
//! carries the generation it was started for, and older answers are dropped.

use crate::authenticode::Verdict as Win;
use crate::cert;
use crate::check::{Dot, Fetched, Local, Release, Rows};
use crate::expected::{self, Expected, Pasted};
use crate::hash::{self, Algo, HashError, Hashed};
use crate::inspect::{self, Gathered, Pass, SigFile};
use crate::minisign::{self, Outcome};
use crate::portable::Mode;
use crate::sums::{self, Planned};
use crate::time;
use crate::verdict::{self, Facts, Sig, Source, Tone};
use crate::{AppWindow, CertItem, CertLine, CertLink, CheckDot, CheckRow, DiffLine, HashLine, KeyRow, ListRow, Prefs, SavedKey, ToastItem, ToastKind, prefs};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What the controller needs from outside: where prefs live, the key VibeWare signs with, how to
/// wake the UI thread, and the calls that leave the window (pickers, clipboard, Explorer).
pub struct Deps {
    pub prefs: prefs::Store<Prefs>,
    /// VibeWare's release key (`minisign::Key::vibeware()`; tests hand in a throwaway one).
    pub vibeware: minisign::Key,
    /// Called from any thread when a message is waiting (the app posts a `pump` to the loop).
    pub wake: Arc<dyn Fn() + Send + Sync>,
    pub pick_files: Box<dyn Fn() -> Vec<PathBuf>>,
    pub pick_sums: Box<dyn Fn() -> Option<PathBuf>>,
    /// A certificate file to inspect (false), or a private key to match (true).
    pub pick_cert: Box<dyn Fn(bool) -> Option<PathBuf>>,
    pub copy: Box<dyn Fn(&str) -> bool>,
    pub paste: Box<dyn Fn() -> Option<String>>,
    /// Show the file in Explorer; why not, when Explorer cannot take it.
    pub reveal: Reveal,
    /// A web page in the browser (About's link).
    pub open_url: Box<dyn Fn(&str)>,
    /// The install check's offline half, on its worker: this copy's files, their signatures and
    /// hashes (`trust::inspect_from`; true: installed, so the uninstaller too).
    pub inspect: Fetcher<bool, Local>,
    /// The install check's online half, on its worker: the release list at a path on the site,
    /// waited for at most `release.wait`. Only `main` hands in the real one (the exe's
    /// `net::fetch_release_list`, in no test build); the tests hand in fakes.
    pub fetch: Fetcher<str, Fetched>,
    /// What the check holds the list to: the app, its version, the list's key, the code signer.
    pub release: Release,
    /// Installed, or portable (settings beside the exe; read-only: in memory).
    pub mode: Mode,
}

/// A blocking call the check's worker makes.
pub type Fetcher<A, R> = Arc<dyn Fn(&A) -> R + Send + Sync>;

/// What Windows records of any program it runs: said in the Portable chip's tip.
const PORTABLE_TRACE: &str = "Nothing goes to this PC's profile or registry, but Windows still records that a program ran (Prefetch, recent-programs lists) and the folders its file dialogs opened.";

/// How often the window looks whether a running check has its answer.
const CHECK_POLL_MS: u64 = 50;

/// `fetch` on a thread of its own, waited for at most `deadline` (FETCH_DEADLINE):
/// past it the answer is `TimedOut`, whatever the site or a proxy is doing, and the thread is
/// left to end by itself (the real fetcher's read loop stops at the same deadline, and WinHTTP's
/// own timeouts bound each step); its late answer goes nowhere.
fn fetch_within(fetch: Fetcher<str, Fetched>, path: String, deadline: Duration) -> Fetched {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(fetch(&path));
    });
    match rx.recv_timeout(deadline) {
        Ok(f) => f,
        Err(RecvTimeoutError::Timeout) => Fetched::TimedOut,
        Err(RecvTimeoutError::Disconnected) => Fetched::Failed("the fetch stopped before it answered".into()),
    }
}

/// Show a file in Explorer; why not, when Explorer cannot take it.
pub type Reveal = Box<dyn Fn(&Path) -> Result<(), String>>;

// ---------- what was opened ----------

/// What a set of dropped paths turned out to be (decided on a worker: a share may be slow).
#[derive(Debug)]
enum Opened {
    /// One file, with the value of the checksum file it was opened through (and that file's path),
    /// and whether it is a certificate file with a hash or signature beside it (`companion`).
    One(PathBuf, Option<(Expected, PathBuf)>, bool),
    /// A folder, or a checksum file's folder: every file under `root`; with `sums`, checked
    /// against that checksum file.
    Folder { root: PathBuf, sums: Option<(PathBuf, expected::Sums)>, note: Option<String> },
    /// Several files and folders dropped together.
    Many(Vec<PathBuf>),
}

// The checksum list at a folder's top (`folder_sums`) is sums.rs's, shared with both command
// lines (`--check` and the companion, which links no window code).
pub use crate::sums::{FolderList, folder_sums};

fn classify(paths: Vec<PathBuf>) -> Result<Opened, String> {
    // Read by their exact names (`end.` is not `end`), shown without `\\?\`.
    let paths: Vec<PathBuf> = paths.iter().map(|p| crate::host::exact(p)).collect();
    if paths.len() == 1 {
        let p = &paths[0];
        let m = std::fs::metadata(p).map_err(|e| format!("{}: {}", crate::host::shown(p), crate::host::io_words(&e)))?;
        if m.is_dir() {
            let (sums, note) = folder_sums(p).map_err(|e| format!("{}: {e}", crate::host::shown(p)))?;
            return Ok(Opened::Folder { root: p.clone(), sums, note });
        }
        // A checksum file: the file it is for, or every file it lists.
        let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        if let Some(hint) = sums::sums_kind(&name)
            && let Ok(s) = sums::read_sums(p, hint)
        {
            let dir = p.parent().unwrap_or(Path::new("."));
            // "x.iso.sha256" holding a bare hash, or one line naming its file.
            if let Some((c, e)) = sums::companion(p, &s) {
                return Ok(Opened::One(c, Some((Expected { algo: e.algo, hex: e.hex }, p.clone())), false));
            }
            if s.entries.iter().any(|e| !e.name.is_empty()) {
                return Ok(Opened::Folder { root: dir.to_path_buf(), sums: Some((p.clone(), s)), note: None });
            }
        }
        let with = p.file_name().is_some_and(cert::is_cert_name) && companion(p);
        return Ok(Opened::One(p.clone(), None, with));
    }
    Ok(Opened::Many(paths))
}

/// An outcome that rests on the key the signature names (checked with it): one that no longer
/// stands once that key is removed.
fn by_key(o: &Outcome) -> bool {
    matches!(o, Outcome::Good { .. } | Outcome::WrongName { .. } | Outcome::Tampered { .. } | Outcome::NotARelease { .. })
}

/// Whether a hash or a signature for `p` lies beside it (`<file>.sha256`, `<file>.minisig`, a
/// SHA256SUMS that names it...), or one is there that could not be read: a certificate file with
/// one is checked as a download, as `--check` does. Blocking: on a worker.
fn companion(p: &Path) -> bool {
    let (found, unread) = sums::find_expected(p);
    found.is_some() || unread.is_some() || minisign::signature_files(p).iter().any(|s| !matches!(crate::host::look(s), Ok(None)))
}

// ---------- one file ----------

struct One {
    path: PathBuf,
    gathered: Option<Gathered>,
    facts: Facts,
    /// What is in the Expected field, and what it reads as.
    typed: String,
    typed_read: Pasted,
    /// From the command line (`VibeVerify.exe <file> <hash>`).
    argument: Option<Expected>,
    /// The checksum file beside it: its line's value and its path.
    sidecar: Option<(Expected, PathBuf)>,
    /// The value of the list it was opened from, and that checksum file's path.
    listed: Option<(Expected, PathBuf)>,
    /// The key ID the checksum file's own signature names (`facts.list_sig`).
    list_key: Option<[u8; 8]>,
    /// The pass under way (its sequence), what it computes, when it started, how far it got.
    pass_seq: u64,
    passing: Option<(Vec<Algo>, Instant)>,
    took: Option<(Duration, u64)>,
    cancel: Arc<AtomicBool>,
    /// Opened from the list (Back returns to it).
    from_list: bool,
    /// The key ID the signature beside it names.
    sig_key: Option<[u8; 8]>,
}

impl One {
    fn new(path: PathBuf) -> One {
        let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| path.display().to_string());
        One {
            facts: Facts::new(&name),
            path,
            gathered: None,
            typed: String::new(),
            typed_read: Pasted::Empty,
            argument: None,
            sidecar: None,
            listed: None,
            list_key: None,
            pass_seq: 0,
            passing: None,
            took: None,
            cancel: Arc::new(AtomicBool::new(false)),
            from_list: false,
            sig_key: None,
        }
    }

    /// The value compared with, by precedence: typed, the command line, the list it was
    /// opened from, the checksum file beside it.
    fn choose_expected(&mut self) {
        self.facts.expected = match &self.typed_read {
            Pasted::Value { expected, .. } => Some((expected.clone(), Source::Pasted)),
            Pasted::Invalid(_) => None,
            Pasted::Empty => match (&self.argument, self.listed.as_ref().or(self.sidecar.as_ref())) {
                (Some(a), _) => Some((a.clone(), Source::Argument)),
                (None, Some((e, p))) => Some((e.clone(), Source::File(p.clone()))),
                _ => None,
            },
        };
        self.settle_lines();
    }

    /// Compared with the checksum file beside it: its other lines for this file count too, and one
    /// that does not match is what it is compared with (`verdict::contradicting`).
    /// Once their algorithms are computed (the first pass hashes them).
    fn settle_lines(&mut self) {
        let Some(f) = self.gathered.as_ref().and_then(|g| g.sidecar.clone()) else { return };
        let from_sidecar = matches!(self.typed_read, Pasted::Empty) && self.argument.is_none() && self.listed.is_none() && matches!(&self.facts.expected, Some((_, Source::File(p))) if *p == f.path);
        if from_sidecar && let Some(x) = crate::verdict::contradicting(&self.facts, &f.others) {
            self.facts.expected = Some((x, Source::File(f.path)));
        }
    }

    fn computed(&self) -> Vec<Algo> {
        match &self.facts.hashed {
            Some(Ok(h)) => h.digests.iter().map(|(a, _)| *a).collect(),
            _ => Vec::new(),
        }
    }
}

// ---------- many files ----------

#[derive(Clone, Debug, PartialEq)]
enum RowState {
    Queued,
    Hashing(u8),
    Hashed,
    Match,
    Mismatch,
    Missing,
    NotListed,
    Refused(String),
    Failed(String),
    /// Not hashed: the hashing was stopped first.
    Stopped,
}

#[derive(Clone, Debug)]
struct Row {
    rel: String,
    path: Option<PathBuf>,
    size: Option<u64>,
    expected: Option<Expected>,
    state: RowState,
    sha256: Option<String>,
    /// The digest in the expected algorithm (when it is not SHA-256).
    other: Option<String>,
    /// The size and modified time of the bytes hashed (Create looks again before it writes).
    hashed_at: Option<Stamp>,
}

impl Row {
    fn hashable(&self) -> bool {
        self.path.is_some() && !matches!(self.state, RowState::NotListed | RowState::Refused(_))
    }
}

/// Every list row needs SHA-256, plus the listed algorithm only if it differs.
/// These slices are shared by all the readers, even for a folder of 200 000 files.
fn list_algos(algo: Algo) -> &'static [Algo] {
    match algo {
        Algo::Sha256 => &[Algo::Sha256],
        Algo::Sha512 => &[Algo::Sha256, Algo::Sha512],
        Algo::Sha1 => &[Algo::Sha256, Algo::Sha1],
        Algo::Md5 => &[Algo::Sha256, Algo::Md5],
    }
}

struct List {
    title: String,
    /// The folder a SHA256SUMS can be written into (a folder without a checksum file).
    root: Option<PathBuf>,
    /// The checksum file checked against.
    sums: Option<PathBuf>,
    rows: Vec<Row>,
    skipped: Vec<(String, String)>,
    /// Lines of the checksum file that could not be read (they vouch for nothing).
    damaged: usize,
    running: bool,
    stopped: bool,
    bytes_total: u64,
    bytes_done: u64,
    /// The progress bar counts completed work, but throughput counts only bytes read.
    bytes_read: u64,
    started: Instant,
    took: Option<Duration>,
    cancel: Arc<AtomicBool>,
    hash_algo: Algo,
    /// The checksum file's lines as read: its own signature is checked over them read again.
    lines: Option<Arc<expected::Sums>>,
    /// That signature, once the hashing is done (`sums::list_signature`; None inside: no
    /// signature beside it), and whether it is being checked again (a key was added).
    sig: Option<ListSig>,
    sig_checking: bool,
}

/// What `sums::list_signature` found: the outcome and the key ID it names.
type ListSig = Option<(Outcome, Option<[u8; 8]>)>;

impl List {
    /// What the rows that match their checksum file prove, in `--check`'s words:
    /// green only when the list's own signature checks out with a known key and no match is by
    /// MD5 or SHA-1; a signature that does not check out is danger. Red wins, as in `--check`:
    /// a listed file that does not match, is missing, unreadable or refused, or
    /// a line of the list that could not be read, is danger; a run stopped short is neutral;
    /// neither is ever green, signed or not. None while the files are hashed or there is nothing
    /// to say (no list; nothing matched and nothing failed).
    fn proof(&self) -> Option<(Tone, String)> {
        let sig = self.sig.as_ref()?;
        if self.running {
            return None;
        }
        let sums = self.sums.as_ref()?;
        let sig = sig.as_ref().map(|(o, _)| o);
        let matched = self.rows.iter().filter(|r| r.state == RowState::Match);
        let (n, weak) = matched.fold((0, 0), |(n, w), r| (n + 1, w + usize::from(r.expected.as_ref().is_some_and(|e| e.algo.weak()))));
        let tampered = matches!(sig, Some(Outcome::Tampered { .. }));
        let failed = self.rows.iter().filter(|r| matches!(r.state, RowState::Mismatch | RowState::Missing | RowState::Failed(_) | RowState::Refused(_))).count();
        let listed = self.rows.iter().filter(|r| r.state != RowState::NotListed).count();
        // Nothing matched: still danger when a listed file did not check out or a line could not
        // be read (as `--check` fails it), nothing to say otherwise.
        if n == 0 && !tampered && (listed == 0 || failed + self.damaged == 0) {
            return None;
        }
        let name = minisign::clean(&sums.file_name().map(|n| n.to_string_lossy()).unwrap_or_default(), 200);
        if !tampered && (failed > 0 || self.damaged > 0 || self.stopped) {
            return Some(verdict::list_incomplete(&name, n, listed, failed, self.damaged, self.stopped));
        }
        Some(verdict::list_verdict(&name, sig, weak))
    }

    /// The matching rows are verified: VERIFIED and "match" in green.
    fn verified(&self) -> bool {
        matches!(self.proof(), Some((Tone::Ok, _)))
    }
}

// ---------- a certificate file ----------

/// Why a certificate file is read.
#[derive(Clone, Copy, Debug, PartialEq)]
enum CertFor {
    /// The view's own file (opened, read again, or opened with a PFX password).
    View,
    /// Dropped on an open certificate: a file of keys only is compared with it; anything else
    /// opens in its place.
    Dropped,
    /// Picked with Match a key…: its keys are compared with the open certificate.
    Key,
}

struct CertState {
    path: PathBuf,
    /// The read under way or done (its number): an answer for another is dropped.
    seq: u64,
    reading: bool,
    read: Option<Result<cert::Inspected, String>>,
    /// Keys picked or dropped on it (their public halves).
    extra: Vec<cert::KeyFound>,
    /// The entry shown.
    shown: usize,
    password_status: (Tone, String),
    /// The entry whose chain is being built online.
    online: Option<usize>,
    /// Entries whose chain is being built (offline, on demand: the shown one's).
    chaining: Vec<usize>,
    /// The file's certificates in one store, made once per read; why not, when it could not be.
    chainer: Result<Arc<cert::Chainer>, String>,
    /// Private keys that are in files dropped on it or picked, and were not read (said in the
    /// key line: "matches nothing" is not known with them).
    unread: Vec<String>,
    took: Option<Duration>,
}

impl CertState {
    fn new(path: PathBuf, seq: u64) -> CertState {
        CertState {
            path,
            seq,
            reading: true,
            read: None,
            extra: Vec::new(),
            shown: 0,
            password_status: (Tone::Neutral, String::new()),
            online: None,
            chaining: Vec::new(),
            chainer: Err("the file is not read yet".into()),
            unread: Vec::new(),
            took: None,
        }
    }

    /// The private keys there and not read: the file's own, and those of files dropped on it.
    fn unread(&self) -> Vec<String> {
        let mut u = match &self.read {
            Some(Ok(i)) => i.keys_not_read.clone(),
            _ => Vec::new(),
        };
        u.extend(self.unread.iter().cloned());
        u
    }

    /// The file's keys and the ones picked or dropped on it.
    fn keys(&self) -> Vec<cert::KeyFound> {
        let mut k = match &self.read {
            Some(Ok(i)) => i.keys.clone(),
            _ => Vec::new(),
        };
        k.extend(self.extra.iter().cloned());
        k
    }

    /// A certificate or request is shown (keys can be compared with it).
    fn has_entries(&self) -> bool {
        matches!(&self.read, Some(Ok(i)) if !i.entries.is_empty())
    }
}

/// The certificate view's chain: the links, the answer, its tone, whether Look online is offered.
type ChainShown = (Vec<(String, Tone)>, String, Tone, bool);

/// Everything the certificate view shows, in words (the window and Copy details both use it).
struct CertShown {
    tone: Tone,
    title: String,
    detail: String,
    summary: String,
    password_needed: bool,
    /// With several entries: the shown one's place, how many, and its row's title.
    shown_of: Option<(usize, usize, String)>,
    /// (label, value shown, tone, copy, a11y, value in full)
    lines: Vec<(String, String, Tone, String, String, String)>,
    /// The links, the answer, its tone, whether Look online is offered.
    chain: Option<ChainShown>,
    key: Option<(String, Tone)>,
    notes: String,
}

fn now_unix() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Subject alternative names in words: DNS names bare, the others with their kind; at most
/// `cap` of them (the rest counted).
fn names_words(names: &[crate::x509::AltName], cap: usize) -> String {
    let mut v: Vec<String> = names.iter().take(cap).map(|(k, n)| if *k == "DNS" { minisign::clean(n, 300) } else { format!("{} ({k})", minisign::clean(n, 300)) }).collect();
    if names.len() > cap {
        v.push(format!("… and {} more (Copy details has them all)", time::group((names.len() - cap) as u64)));
    }
    v.join(", ")
}

/// A row of IN THE FILE: "Certificate · www.example.test".
fn item_title(e: &cert::Entry) -> String {
    let kind = if e.kind == cert::Kind::Request { "Request" } else { "Certificate" };
    format!("{kind} · {}", minisign::clean(&e.short(), 120))
}

/// The rows of IN THE FILE (title, detail, tone), made once per read on the worker (a bundle of
/// thousands is listed without the window's thread building them again); none
/// for a file of one.
fn cert_items(entries: &[cert::Entry], now: i64) -> Vec<(String, String, Tone)> {
    use crate::cert::Kind;
    if entries.len() < 2 {
        return Vec::new();
    }
    entries
        .iter()
        .map(|e| {
            let (tone, detail) = match (&e.kind, &e.fields) {
                (Kind::Request, _) => (Tone::Neutral, "a certificate request".to_string()),
                (Kind::Certificate, Ok(f)) => {
                    // Coloured only when something is wrong (a list of green rows says nothing).
                    let t = match cert::validity(f.not_before.unwrap_or(i64::MIN), f.not_after.unwrap_or(i64::MAX), now).0 {
                        Tone::Ok => Tone::Neutral,
                        t => t,
                    };
                    let by = if f.self_issued() { "self-signed".to_string() } else { format!("issued by {}", minisign::clean(&f.issuer.as_ref().map(|n| n.short()).unwrap_or_default(), 80)) };
                    (t, format!("{by} · until {}", cert::date(f.not_after.unwrap_or(0))))
                }
                (Kind::Certificate, Err(_)) => (Tone::Warn, "its fields could not be read".to_string()),
            };
            (item_title(e), detail, tone)
        })
        .collect()
}

/// What a read hands the window besides the file's contents: the entry shown first, the rows,
/// the store chains are built against (the shown one's chain is built already).
struct Prep {
    shown: usize,
    items: Vec<(String, String, Tone)>,
    chainer: Result<Arc<cert::Chainer>, String>,
}

/// On the worker, after a read: the entry shown first (with `extra`, keys dropped on it before),
/// the rows, one store, and the shown certificate's chain.
fn prepare(ins: &mut cert::Inspected, extra: &[cert::KeyFound], now: i64) -> Prep {
    let mut keys = ins.keys.clone();
    keys.extend(extra.iter().cloned());
    let shown = cert::first_shown(&ins.entries, &keys);
    let items = cert_items(&ins.entries, now);
    let chainer = if ins.entries.iter().any(|e| e.kind == cert::Kind::Certificate) { cert::Chainer::new(&ins.entries).map(Arc::new) } else { Err("no certificate".into()) };
    if let Some(e) = ins.entries.get_mut(shown).filter(|e| e.kind == cert::Kind::Certificate) {
        e.chain = Some(match &chainer {
            Ok(ch) => ch.chain(&e.der, false),
            Err(why) => Err(why.clone()),
        });
    }
    Prep { shown, items, chainer }
}

/// `full`: the long values whole (Copy details), not capped for the window.
fn cert_shown(c: &CertState, now: i64, full: bool) -> CertShown {
    use crate::cert::{Kind, Pfx};
    use crate::x509;
    let mut s = CertShown { tone: Tone::Busy, title: "Reading…".into(), detail: String::new(), summary: String::new(), password_needed: false, shown_of: None, lines: Vec::new(), chain: None, key: None, notes: String::new() };
    let ins = match &c.read {
        None => return s,
        Some(Err(why)) => {
            s.tone = Tone::Danger;
            s.title = "Could not read the file".into();
            s.detail = minisign::clean(why, 600);
            return s;
        }
        Some(Ok(i)) => i,
    };
    let keys = c.keys();
    let unread = c.unread();
    let (t, title, detail) = cert::headline(ins, &keys, c.shown, now, &unread);
    (s.tone, s.title, s.detail) = (t, title, detail);
    s.password_needed = matches!(ins.pfx, Pfx::Locked | Pfx::WrongPassword);
    let certs = ins.entries.iter().filter(|e| e.kind == Kind::Certificate).count();
    let requests = ins.entries.len() - certs;
    let mut counts = Vec::new();
    if certs > 0 {
        counts.push(plural(certs, "certificate", "certificates"));
    }
    if requests > 0 {
        counts.push(plural(requests, "request", "requests"));
    }
    if !ins.keys.is_empty() {
        counts.push(plural(ins.keys.len(), "private key", "private keys"));
    }
    s.summary = match (ins.format, ins.pfx) {
        (_, Pfx::Locked | Pfx::WrongPassword) => "PFX · protected by a password".into(),
        ("", _) => "Not a certificate file".into(),
        (f, _) if counts.is_empty() => format!("{f} · nothing VibeVerify reads"),
        (f, _) => format!("{f} · {}", counts.join(", ")),
    };
    s.notes = ins.notes.iter().map(|n| minisign::clean(n, 300)).collect::<Vec<_>>().join(" · ");
    if ins.entries.len() > 1 {
        s.shown_of = ins.entries.get(c.shown).map(|e| (c.shown, ins.entries.len(), item_title(e)));
    }
    let mut line = |label: &str, value: String, tone: Tone, copy: String, a11y: &str, full: Option<String>| {
        let full = full.unwrap_or_else(|| value.clone());
        s.lines.push((label.into(), value, tone, copy, a11y.into(), full));
    };
    let Some(e) = ins.entries.get(c.shown) else {
        // Keys only.
        for k in &ins.keys {
            line("KEY", format!("{}. The private key itself is never shown.", k.what), Tone::Neutral, String::new(), "Private key found", None);
        }
        return s;
    };
    if let Ok(f) = &e.fields {
        line("SUBJECT", minisign::clean(&f.subject.display(), 2000), Tone::Neutral, String::new(), "Subject", None);
        if e.kind == Kind::Certificate {
            let issuer = if f.self_issued() { "Itself (self-signed)".into() } else { minisign::clean(&f.issuer.as_ref().map(|n| n.display()).unwrap_or_default(), 2000) };
            line("ISSUER", issuer, Tone::Neutral, String::new(), "Issuer", None);
        }
        let (names, full, nt) = match &f.ext.names {
            None => ("None (it names no alternative names)".to_string(), None, Tone::Neutral),
            Some(Err(why)) => (format!("Could not be read: {why}"), None, Tone::Warn),
            // The whole list only for Copy details (380 000 names cost half a second each push).
            Some(Ok(v)) => (names_words(v, 50), full.then(|| names_words(v, usize::MAX)), Tone::Neutral),
        };
        line("NAMES", names, nt, String::new(), "Names", full);
        if let (Some(nb), Some(na)) = (f.not_before, f.not_after) {
            let (t, w) = cert::validity(nb, na, now);
            line("VALID", format!("{w} · valid from {}", cert::date(nb)), t, String::new(), "Valid", None);
        }
        line("KEY", f.key_words(), Tone::Neutral, String::new(), "Public key", None);
        let (sig, weak) = x509::signature_name(&f.signature_alg);
        let mut sig_line = if weak { format!("{sig} (weak)") } else { sig };
        let mut sig_tone = if weak { Tone::Warn } else { Tone::Neutral };
        if e.kind == Kind::Request {
            match &e.signature_ok {
                Some(Ok(true)) => sig_line.push_str(" · its own signature checks out"),
                Some(Ok(false)) => {
                    sig_line.push_str(" · its own signature does not check out");
                    sig_tone = Tone::Danger;
                }
                Some(Err(why)) => {
                    sig_line.push_str(&format!(" · not checked: {}", minisign::clean(why, 200)));
                    sig_tone = cert::worse(sig_tone, Tone::Warn);
                }
                None => {}
            }
        }
        line("SIGNATURE", sig_line, sig_tone, String::new(), "Signature algorithm", None);
        let ku = f.ext.key_usage.as_ref().map(|r| match r {
            Ok(b) => x509::key_usage_words(*b).join(", "),
            Err(why) => format!("key usage could not be read: {why}"),
        });
        let eku = f.ext.ext_key_usage.as_ref().map(|r| match r {
            Ok(v) => v.iter().map(|o| x509::eku_name(o)).collect::<Vec<_>>().join(", "),
            Err(why) => format!("extended key usage could not be read: {why}"),
        });
        let usage = match (ku.filter(|s| !s.is_empty()), eku.filter(|s| !s.is_empty())) {
            (None, None) => "None stated (any use)".to_string(),
            (Some(a), None) | (None, Some(a)) => a,
            (Some(a), Some(b)) => format!("{a} · {b}"),
        };
        line("USAGE", usage, Tone::Neutral, String::new(), "Usage", None);
        if e.kind == Kind::Certificate {
            let ca = match &f.ext.ca {
                None => "Not stated (so not a certificate authority)".to_string(),
                Some(Ok((true, Some(n)))) => format!("Yes, a certificate authority (path length {n})"),
                Some(Ok((true, None))) => "Yes, a certificate authority".into(),
                Some(Ok((false, _))) => "No (an end-entity certificate)".into(),
                Some(Err(why)) => format!("Could not be read: {why}"),
            };
            line("AUTHORITY", ca, Tone::Neutral, String::new(), "Certificate authority", None);
            if let Some(serial) = &f.serial {
                let hex = crate::der::unsigned(serial).map(crate::hash::hex).unwrap_or_default().to_ascii_uppercase();
                line("SERIAL", hex.clone(), Tone::Neutral, hex, "Serial", None);
            }
        }
    }
    line("SHA-256", e.sha256.clone(), Tone::Neutral, e.sha256.clone(), "Fingerprint SHA-256", None);
    line("SHA-1", e.sha1.clone(), Tone::Neutral, e.sha1.clone(), "Fingerprint SHA-1", None);
    if let Some(ch) = &e.chain {
        s.chain = Some(match ch {
            Ok(chain) => {
                use crate::cert::trust;
                let n = chain.links.len();
                let links = chain
                    .links
                    .iter()
                    .enumerate()
                    .map(|(k, l)| {
                        let place = if l.in_file { "in the file" } else if chain.online { "on this computer or fetched" } else { "on this computer" };
                        let (extra, tone) = if l.errors & trust::NOT_SIGNATURE_VALID != 0 {
                            (" · its signature does not check out", Tone::Danger)
                        } else if l.errors & trust::NOT_TIME_VALID != 0 {
                            (" · expired or not yet valid", Tone::Danger)
                        } else if k + 1 == n && chain.errors & trust::PARTIAL_CHAIN != 0 {
                            (" · its issuer was not found", Tone::Warn)
                        } else if k + 1 == n && l.errors & trust::UNTRUSTED_ROOT != 0 {
                            (" · a root Windows does not trust", Tone::Warn)
                        } else {
                            ("", Tone::Neutral)
                        };
                        (format!("{}  {} · {place}{extra}", k + 1, minisign::clean(&l.name, 200)), tone)
                    })
                    .collect();
                let (t, w) = cert::chain_words(chain);
                let busy = c.online == Some(c.shown);
                let status = if busy { "Looking online…".to_string() } else { format!("{w} · revocation not checked{}", if chain.online { " · looked online" } else { "" }) };
                (links, status, if busy { Tone::Busy } else { t }, !busy && !chain.online && chain.errors & trust::PARTIAL_CHAIN != 0)
            }
            Err(why) => (Vec::new(), format!("Not built: {}", minisign::clean(why, 300)), Tone::Warn, false),
        });
    } else if e.kind == Kind::Certificate {
        // Built on demand for the one shown.
        s.chain = Some((Vec::new(), "Building the chain…".into(), Tone::Busy, false));
    }
    let (kt, kw) = cert::key_words_for(&ins.entries, &keys, c.shown, &unread);
    s.key = Some((minisign::clean(&kw, 600), kt));
    s
}

/// What Copy details copies: the view in plain text (cleaned like everything shown).
fn cert_text(c: &CertState, s: &CertShown) -> String {
    let mut out = vec![s.title.clone()];
    if !s.detail.is_empty() {
        out.push(s.detail.clone());
    }
    out.push(String::new());
    out.push(format!("FILE: {}", minisign::clean(&crate::host::shown(&c.path), 2000)));
    if !s.summary.is_empty() {
        out.push(format!("IN IT: {}", s.summary));
    }
    if let Some((i, n, title)) = &s.shown_of {
        out.push(format!("SHOWN: {} of {}: {title}", time::group(*i as u64 + 1), time::group(*n as u64)));
    }
    for (label, _, _, _, _, full) in &s.lines {
        out.push(format!("{label}: {full}"));
    }
    if let Some((links, status, _, _)) = &s.chain {
        out.push("CHAIN:".into());
        for (l, _) in links {
            out.push(format!("  {l}"));
        }
        out.push(format!("  {status}"));
    }
    if let Some((k, _)) = &s.key {
        out.push(format!("PRIVATE KEY: {k}"));
    }
    if !s.notes.is_empty() {
        out.push(format!("NOT READ: {}", s.notes));
    }
    out.join("\r\n")
}

/// The status line's right side: where the work happens, and that nothing is uploaded (it was
/// About's line; About's Network fact says when the app goes online). After Look online, for
/// that file, it says so.
fn status_right(st: &State) -> &'static str {
    let looked = st.view == View::Cert && st.cert.as_ref().is_some_and(|c| st.looked_online.as_ref() == Some(&c.path));
    if looked { "Looked online for missing issuers" } else { "Everything happens on this computer: nothing is uploaded" }
}

/// A row's news: its state, SHA-256, the expected algorithm's digest, what was hashed.
type Update = (usize, RowState, Option<String>, Option<String>, Option<Stamp>);

/// The size and modified time of the bytes a hash is of, and the file they came from.
type Stamp = (u64, Option<std::time::SystemTime>, Option<crate::host::FileId>);

enum Msg {
    Classified { epoch: u64, result: Result<Opened, String>, expected: Option<Expected> },
    /// With the signature on the checksum file whose value is compared (`sums::list_signature`).
    Gathered { epoch: u64, result: Result<Gathered, String>, list_sig: Option<Box<(Outcome, Option<[u8; 8]>)>> },
    Progress { epoch: u64, seq: u64, done: u64, total: u64 },
    /// `took`: the pass itself (not the looking around before it).
    Passed { epoch: u64, seq: u64, pass: Pass, took: Duration },
    Windows { epoch: u64, verdict: (Win, Option<crate::hash::FileStamp>) },
    Planned { epoch: u64, result: Result<(List, String), String> },
    ListUpdate { epoch: u64, updates: Vec<Update>, bytes: u64 },
    ListDone { epoch: u64, stopped: bool, bytes_read: u64 },
    /// The list's own signature, checked when the hashing is done (or again: a key was added).
    ListSig { epoch: u64, sig: Option<Box<(Outcome, Option<[u8; 8]>)>> },
    /// `epoch`: the list it was for (a question about another list's file is never asked).
    Written { epoch: u64, result: Result<(PathBuf, usize), WriteError> },
    /// prefs.json read at last after a blind start, with this window's first `upto` changes on
    /// it (the window puts the later ones on again).
    PrefsRead { prefs: Prefs, upto: u64 },
    /// prefs.json went bad while the window was open (it is kept aside by the save).
    PrefsGarbled,
    /// A certificate file read (`seq`: the read it answers). `companion`: a file dropped on the
    /// certificate has a hash or signature beside it (it is checked as a download).
    CertRead { epoch: u64, seq: u64, purpose: CertFor, path: PathBuf, result: Result<cert::Inspected, String>, prep: Prep, companion: bool, took: Duration },
    /// A chain built (on demand, or `online` with Look online) for entry `index` of read `seq`.
    CertChain { epoch: u64, seq: u64, index: usize, online: bool, result: Result<cert::Chain, String> },
    /// What was dropped on the certificate is no file (a folder named `certs.pem`): it opens
    /// as anything dropped does.
    NotForCert { seq: u64, path: PathBuf },
}

/// Why SHA256SUMS was not written: one is there (ask first), or the write failed.
enum WriteError {
    Exists(PathBuf),
    Failed(String),
}
use WriteError::{Exists, Failed};

#[derive(Clone, Copy, PartialEq, Debug)]
enum View {
    Empty,
    One,
    List,
    Cert,
}

/// What the yes/no dialog is asking.
#[derive(Clone, Debug, PartialEq)]
enum Ask {
    /// That file, of the list of that epoch.
    Replace(PathBuf, u64),
}

struct State {
    prefs: Prefs,
    view: View,
    /// Bumped by every open (and close): answers for an older one are dropped.
    epoch: u64,
    list_epoch: u64,
    opening: bool,
    one: Option<One>,
    list: Option<List>,
    /// The hash pasted before any file was opened ("or paste a hash first").
    pre: String,
    pre_read: Pasted,
    pre_seq: i32,
    expected_seq: i32,
    windows_pending: bool,
    /// How many prefs changes this window has made (each numbered by it, from 1).
    prefs_sent: u64,
    /// Started blind: the changes made until the prefs thread hands the file over (`PrefsRead`),
    /// so those made after its read are put on again. None once read, or never blind.
    prefs_unread: Option<Vec<(u64, PrefsChange)>>,
    writing: bool,
    /// What was opened last (Check again opens it again).
    source: Vec<PathBuf>,
    /// The listing of a list under way, before it has rows (Close and new opens stop it).
    planning: Option<Arc<AtomicBool>>,
    ask: Option<Ask>,
    toasts: Vec<(i32, String, ToastKind)>,
    toast_seq: i32,
    toast_time: std::collections::HashMap<i32, (u32, u64)>,
    /// The certificate file shown.
    cert: Option<CertState>,
    /// Numbers for certificate reads (every read gets the next).
    cert_jobs: u64,
    /// A file dropped on the certificate, or picked to match, being read (its number).
    cert_side: Option<u64>,
    /// The certificate file Look online was used for: the status line says so while it
    /// is shown.
    looked_online: Option<PathBuf>,
    /// The install check: its number (an answer for another one does nothing), and while it
    /// runs, where its answer comes from.
    check_seq: u64,
    check_rx: Option<Receiver<(u64, Rows)>>,
}

pub struct App {
    ui: Weak<AppWindow>,
    st: RefCell<State>,
    rows_model: Rc<VecModel<ListRow>>,
    /// IN THE FILE's rows: set once per read, a click changes two rows.
    cert_rows: Rc<VecModel<CertItem>>,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    wake: Arc<dyn Fn() + Send + Sync>,
    store: prefs::Store<Prefs>,
    vibeware: minisign::Key,
    pick_files: Box<dyn Fn() -> Vec<PathBuf>>,
    pick_sums: Box<dyn Fn() -> Option<PathBuf>>,
    pick_cert: Box<dyn Fn(bool) -> Option<PathBuf>>,
    copy: Box<dyn Fn(&str) -> bool>,
    paste: Box<dyn Fn() -> Option<String>>,
    reveal: Reveal,
    /// Wakes the thread that applies the prefs changes queued on the store, in order, onto the
    /// newest ones on disk (reading prefs.json is the disk too: never on the window's thread).
    prefs_tx: Sender<()>,
    /// Changes queued on the store whose wake the prefs thread has not handled yet (written, or
    /// found unwritable, by its flush).
    prefs_pending: Arc<std::sync::atomic::AtomicUsize>,
    open_url: Box<dyn Fn(&str)>,
    inspect: Fetcher<bool, Local>,
    fetch: Fetcher<str, Fetched>,
    release: Release,
    mode: Mode,
    check_rows: Rc<VecModel<CheckRow>>,
    /// The toasts on screen: one model for the window's life, changed in place by id, so a
    /// toast that stays keeps its element (a screen reader announces it once, X15RFTP).
    toast_rows: Rc<VecModel<ToastItem>>,
    check_timer: Timer,
}

type PrefsChange = prefs::Change<Prefs>;

/// How long the window waits at exit for its prefs writer, and then for the last write.
const PREFS_FINISH: Duration = Duration::from_secs(2);

/// The thread that saves prefs changes, in order: `remember` numbers each change and queues it on
/// the store (`Store::queue`: no disk), on the window's thread, in that order, then wakes this
/// thread once per change. It takes every wake already waiting and writes ONCE for the burst
/// (`Store::flush`: every queued change put onto the file as read right before the write,
/// another VibeVerify's changes included, in order; onto this window's own when the file is
/// garbled or missing; nothing while the file cannot be read). Started blind (prefs.json there
/// but unreadable): the file is tried again every 2 s and at every wake, and once it reads, the
/// window is handed what it holds with this window's changes on it, and exactly how many of them
/// that counts (`Store::sight_counted`, counted from this thread's start; a change made
/// after that is put on again by the window). A garbled file kept aside and replaced is told
/// then. Once the store is stopped (`finish_prefs_of` gave up) it writes
/// nothing more and ends.
fn prefs_writer(store: prefs::Store<Prefs>, pending: Arc<std::sync::atomic::AtomicUsize>, tell: impl Fn(Msg) + Send + 'static) -> Sender<()> {
    let (tx, rx) = channel::<()>();
    // The window numbers its changes from 1 from here on (any pushed before are not its own).
    let before = store.pushed();
    std::thread::spawn(move || {
        loop {
            // Changes still waiting after a save that did not get the command line's lock in time
            // (or met a file it could not read) are tried again by this thread once a second, with
            // no other click needed; it sleeps until the next change otherwise.
            let retry = !store.blind() && store.waiting();
            let woke = if store.blind() || retry {
                match rx.recv_timeout(Duration::from_secs(if retry { 1 } else { 2 })) {
                    Ok(()) => true,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => false,
                    Err(_) => break,
                }
            } else {
                match rx.recv() {
                    Ok(()) => true,
                    Err(_) => break,
                }
            };
            if woke {
                let mut woken = 1;
                while rx.try_recv().is_ok() {
                    woken += 1;
                }
                store.flush();
                if store.take_garbled() {
                    tell(Msg::PrefsGarbled);
                }
                pending.fetch_sub(woken, Ordering::SeqCst);
            } else if retry {
                store.flush();
                if store.take_garbled() {
                    tell(Msg::PrefsGarbled);
                }
            }
            if let Some((prefs, n)) = store.sight_counted() {
                tell(Msg::PrefsRead { prefs, upto: n - before });
            }
            if store.stopped() {
                break;
            }
        }
    });
    tx
}

/// At exit (and in tests): let the prefs writer take every change waiting (at most `limit`), then
/// write what is unwritten onto the file as it is now, on a thread of its own, waited for at most
/// `limit` too: a prefs file on a share that stopped answering never holds the window's thread
/// for good. A file that still cannot be read gets nothing (the
/// change is lost, the other instance's prefs are not). When either wait gives up, the store is
/// stopped (`Store::stop`): after this returns, the only write that can still land is one already
/// inside `write_atomic` at that moment (whole or not at all; the folder made if missing, so a
/// caller that removes the folder waits for it first with `Store::settle`). Every later flush
/// writes nothing; the changes not written are lost, unsaid, as they would be when the process
/// ends.
fn finish_prefs_of(store: &prefs::Store<Prefs>, pending: &std::sync::atomic::AtomicUsize, limit: Duration) {
    let start = Instant::now();
    while pending.load(Ordering::SeqCst) > 0 && start.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(5));
    }
    if pending.load(Ordering::SeqCst) > 0 {
        store.stop();
        return;
    }
    let s = store.clone();
    let (tx, rx) = channel::<()>();
    std::thread::spawn(move || {
        s.flush();
        let _ = tx.send(());
    });
    if rx.recv_timeout(limit).is_err() {
        store.stop();
    }
}

pub fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", time::group(n as u64), if n == 1 { one } else { many })
}

fn tone(t: Tone) -> i32 {
    match t {
        Tone::Neutral => 0,
        Tone::Busy => 1,
        Tone::Ok => 2,
        Tone::Warn => 3,
        Tone::Danger => 4,
    }
}

/// A hex value in lines of 64 (SHA-512 is two).
fn lines64(h: &str) -> String {
    h.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join("\n")
}

/// "4 228 779 bytes (4.0 MB) · modified 2026-10-17 23:26".
fn size_words(size: u64, modified: Option<std::time::SystemTime>) -> String {
    let mut s = format!("{} {}", time::group(size), if size == 1 { "byte" } else { "bytes" });
    if size >= 1024 {
        s.push_str(&format!(" ({})", time::size(size)));
    }
    if let Some(m) = modified.map(time::local_of).filter(|m| !m.is_empty()) {
        s.push_str(&format!(" · modified {m}"));
    }
    s
}

impl App {
    pub fn new(ui: &AppWindow, deps: Deps) -> Rc<App> {
        let (tx, rx) = channel();
        let prefs = deps.prefs.load();
        // Read before the prefs thread starts: once it runs it may read the file and end the
        // blind start before the window's state is made (the changes made until its
        // `PrefsRead` are kept from the very start).
        let blind = deps.prefs.blind();
        let prefs_pending = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let tell = {
            let (tx, wake) = (tx.clone(), deps.wake.clone());
            move |m| {
                let _ = tx.send(m);
                wake();
            }
        };
        let prefs_tx = prefs_writer(deps.prefs.clone(), prefs_pending.clone(), tell);
        let app = Rc::new(App {
            ui: ui.as_weak(),
            st: RefCell::new(State {
                prefs,
                view: View::Empty,
                epoch: 0,
                list_epoch: 0,
                opening: false,
                one: None,
                list: None,
                pre: String::new(),
                pre_read: Pasted::Empty,
                pre_seq: 0,
                expected_seq: 0,
                windows_pending: false,
                prefs_sent: 0,
                prefs_unread: blind.then(Vec::new),
                writing: false,
                source: Vec::new(),
                planning: None,
                ask: None,
                toasts: Vec::new(),
                toast_seq: 0,
                toast_time: Default::default(),
                cert: None,
                cert_jobs: 0,
                cert_side: None,
                looked_online: None,
                check_seq: 0,
                check_rx: None,
            }),
            rows_model: Rc::new(VecModel::default()),
            cert_rows: Rc::new(VecModel::default()),
            tx,
            rx,
            wake: deps.wake,
            store: deps.prefs,
            vibeware: deps.vibeware,
            pick_files: deps.pick_files,
            pick_sums: deps.pick_sums,
            pick_cert: deps.pick_cert,
            copy: deps.copy,
            paste: deps.paste,
            reveal: deps.reveal,
            prefs_tx,
            prefs_pending,
            open_url: deps.open_url,
            inspect: deps.inspect,
            fetch: deps.fetch,
            release: deps.release,
            mode: deps.mode,
            check_rows: Rc::new(VecModel::default()),
            toast_rows: Rc::new(VecModel::default()),
            check_timer: Timer::default(),
        });
        app.wire(ui);
        ui.set_check_rows(ModelRc::from(app.check_rows.clone()));
        ui.set_toasts(ModelRc::from(app.toast_rows.clone()));
        app.show_rows(&Rows::idle());
        // About's version line, and the Portable chip with where a portable copy keeps its settings.
        let bits = if cfg!(target_pointer_width = "64") { "64-bit" } else { "32-bit" };
        let how = if app.mode.portable() { "portable" } else { "installed for you" };
        ui.set_about_line(SharedString::from(format!("version {} · {bits} · {how}", crate::VERSION)));
        ui.set_portable(app.mode.portable());
        let data = app.mode.dir().map(|d| crate::text::clean_max(&d.join(crate::portable::DATA).to_string_lossy(), 2048)).unwrap_or_default();
        ui.set_portable_tip(SharedString::from(match &app.mode {
            Mode::Portable { .. } => format!("Settings and your trusted keys are kept in {data}. {PORTABLE_TRACE}"),
            Mode::ReadOnly { dir } => match crate::portable::data_link(dir) {
                Some(link) => format!("{} is a link, which VibeVerify does not use: settings and trusted keys are kept until VibeVerify closes. {PORTABLE_TRACE}", crate::text::clean_max(&link.to_string_lossy(), 2048)),
                None => format!("{data} cannot be written: settings and trusted keys are kept until VibeVerify closes. {PORTABLE_TRACE}"),
            },
            Mode::Installed => String::new(),
        }));
        app.push_all();
        // A store that never writes keeps nothing aside: no promise of a file it will not make.
        if app.store.broken() && app.store.is_memory_only() {
            app.toast("prefs.json could not be read: the settings are back to their defaults, and the file is left as it is", ToastKind::Error);
        } else if app.store.broken() {
            app.toast("prefs.json could not be read: the settings are back to their defaults, and the old file will be kept as prefs.json.broken", ToastKind::Error);
        }
        if matches!(app.mode, Mode::ReadOnly { .. }) {
            app.toast("Portable, read-only: settings and trusted keys will not be kept", ToastKind::Info);
        }
        app
    }

    fn ui(&self) -> Option<AppWindow> {
        self.ui.upgrade()
    }

    fn wire(self: &Rc<Self>, ui: &AppWindow) {
        ui.set_rows(ModelRc::from(self.rows_model.clone() as Rc<dyn Model<Data = ListRow>>));
        ui.set_c_items(ModelRc::from(self.cert_rows.clone() as Rc<dyn Model<Data = CertItem>>));
        let w = Rc::downgrade(self);
        macro_rules! on {
            ($setter:ident, |$a:ident $(, $arg:ident : $t:ty)*| $body:expr) => {{
                let w = w.clone();
                ui.$setter(move |$($arg: $t),*| {
                    if let Some($a) = w.upgrade() {
                        $body
                    }
                });
            }};
        }
        macro_rules! on_ret {
            ($setter:ident, $default:expr, |$a:ident $(, $arg:ident : $t:ty)*| $body:expr) => {{
                let w = w.clone();
                ui.$setter(move |$($arg: $t),*| match w.upgrade() {
                    Some($a) => $body,
                    None => $default,
                });
            }};
        }
        on!(on_toggle_theme, |a| a.toggle_theme());
        on_ret!(on_copy_text, false, |a, t: SharedString| a.copy_text(&t));
        on!(on_toast_action, |a, id: i32| a.dismiss_toast(id));
        on!(on_toast_dismissed, |a, id: i32| a.dismiss_toast(id));
        on!(on_dialogs_closed, |a| a.dialogs_closed());
        on!(on_check_install, |a| a.check_install());
        on!(on_open_site, |a| (a.open_url)(crate::check::SITE));
        on!(on_browse, |a| a.browse());
        on!(on_browse_sums, |a| a.browse_sums());
        on!(on_close_file, |a| a.close());
        on!(on_back, |a| a.back());
        on!(on_again, |a| a.again());
        on!(on_stop, |a| a.stop());
        on!(on_pre_edited, |a, t: SharedString| a.pre_edited(t.to_string(), false));
        on!(on_pre_paste, |a| a.paste_into_pre());
        on!(on_expected_edited, |a, t: SharedString| a.expected_edited(t.to_string(), false));
        on!(on_expected_paste, |a| a.paste_into_expected());
        on!(on_hash_toggled, |a, i: i32, v: bool| a.hash_toggled(i, v));
        on!(on_reveal, |a| a.reveal_file());
        on!(on_open_keys, |a| a.open_keys());
        on!(on_key_add, |a| a.key_add());
        on!(on_key_remove, |a, i: i32| a.key_remove(i as usize));
        on!(on_keys_closed, |a| a.keys_closed());
        on!(on_create_sums, |a| a.create_sums(None));
        on_ret!(on_copy_list, false, |a| a.copy_list());
        on!(on_row_open, |a, i: i32| a.row_open(i as usize));
        on!(on_confirm_accepted, |a| a.confirm(true));
        on!(on_confirm_cancelled, |a| a.confirm(false));
        on!(on_inspect_cert, |a| a.inspect_cert());
        on!(on_hash_file, |a| a.hash_file());
        on!(on_inspect_as_cert, |a| a.inspect_as_cert());
        on!(on_cert_select, |a, i: i32| a.cert_select(i as usize));
        on!(on_cert_password, |a, t: SharedString| a.cert_password(t.to_string()));
        on!(on_cert_online, |a| a.cert_online());
        on!(on_cert_match_key, |a| a.cert_match_key());
        on_ret!(on_cert_copy_details, false, |a| a.cert_copy_details());
        on_ret!(on_window_key, false, |a, t: SharedString, ctrl: bool, shift: bool| a.window_key(&t, ctrl, shift));
    }

    // ---------- messages ----------

    /// Handle every message waiting (the app calls this when woken).
    pub fn pump(self: &Rc<Self>) {
        while let Ok(m) = self.rx.try_recv() {
            self.handle(m);
        }
    }

    /// Tests: wait until nothing is under way and everything that came back is on screen.
    pub fn settle(self: &Rc<Self>) {
        let start = Instant::now();
        loop {
            self.pump();
            if !self.working() {
                return;
            }
            // Short waits: the prefs thread finishes without a message.
            match self.rx.recv_timeout(Duration::from_millis(10)) {
                Ok(m) => self.handle(m),
                Err(_) if start.elapsed() > Duration::from_secs(60) => panic!("still working after {:?}", start.elapsed()),
                Err(_) => {}
            }
        }
    }

    pub fn working(&self) -> bool {
        let st = self.st.borrow();
        st.opening
            || self.prefs_pending.load(Ordering::SeqCst) > 0
            || st.windows_pending
            || st.writing
            || st.one.as_ref().is_some_and(|o| o.gathered.is_none() && o.facts.error.is_none() || o.passing.is_some())
            || st.list.as_ref().is_some_and(|l| l.running || l.sig_checking)
            || st.cert.as_ref().is_some_and(|c| c.reading || c.online.is_some() || !c.chaining.is_empty())
            || st.cert_side.is_some()
    }

    fn send(&self) -> impl Fn(Msg) + Send + Clone + 'static {
        let tx = self.tx.clone();
        let wake = self.wake.clone();
        move |m| {
            let _ = tx.send(m);
            wake();
        }
    }

    fn handle(self: &Rc<Self>, m: Msg) {
        match m {
            Msg::Classified { epoch, result, expected } => self.classified(epoch, result, expected),
            Msg::Gathered { epoch, result, list_sig } => self.gathered(epoch, result, list_sig),
            Msg::Progress { epoch, seq, done, total } => {
                let mut st = self.st.borrow_mut();
                if st.epoch != epoch {
                    return;
                }
                let Some(o) = st.one.as_mut().filter(|o| o.pass_seq == seq) else { return };
                o.facts.progress = Some((done, total));
                drop(st);
                self.push_one();
            }
            Msg::Passed { epoch, seq, pass, took } => self.passed(epoch, seq, pass, took),
            Msg::Windows { epoch, verdict } => {
                {
                    let mut st = self.st.borrow_mut();
                    if st.epoch != epoch {
                        return;
                    }
                    st.windows_pending = false;
                    if let Some(o) = st.one.as_mut() {
                        o.facts.set_windows(verdict);
                    }
                }
                self.push_one();
            }
            Msg::Planned { epoch, result } => self.planned(epoch, result),
            Msg::ListUpdate { epoch, updates, bytes } => self.list_update(epoch, updates, bytes),
            Msg::ListDone { epoch, stopped, bytes_read } => {
                {
                    let mut st = self.st.borrow_mut();
                    if st.list_epoch != epoch {
                        return;
                    }
                    if let Some(l) = st.list.as_mut() {
                        l.bytes_read = bytes_read;
                        finish_list(l, stopped);
                    }
                }
                self.push_list(true);
                // A key added while the files were hashed.
                if self.list_sig_key_known_now() {
                    self.recheck_list_sig();
                }
            }
            Msg::ListSig { epoch, sig } => self.list_sig(epoch, sig.map(|b| *b)),
            Msg::Written { epoch, result } => {
                self.st.borrow_mut().writing = false;
                let current = self.st.borrow().list_epoch == epoch;
                match result {
                    Ok((p, n)) => {
                        let folder = p.parent().and_then(|d| d.file_name()).map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                        self.toast(format!("Wrote SHA256SUMS in {folder}: {}", plural(n, "file", "files")), ToastKind::Ok)
                    }
                    Err(Exists(p)) if current => self.ask(Ask::Replace(p, epoch)),
                    Err(Exists(_)) => {}
                    Err(Failed(e)) => self.toast(format!("SHA256SUMS was not written: {e}"), ToastKind::Error),
                }
            }
            Msg::PrefsRead { prefs: mut p, upto } => {
                let dark = {
                    let mut st = self.st.borrow_mut();
                    // Changes made since the prefs thread read the file (the same turn as its
                    // message, or later): on again, so the window never shows them undone.
                    for (n, f) in st.prefs_unread.take().unwrap_or_default() {
                        if n > upto {
                            f(&mut p);
                        }
                    }
                    st.prefs = p;
                    st.prefs.dark()
                };
                if let Some(ui) = self.ui() {
                    ui.global::<crate::Theme>().set_dark(dark);
                }
                self.push_all();
                self.push_keys();
                // A key it held may be the one a signature was made with: the file's own, the
                // list view's checksum file's, or the card's checksum file's.
                if self.list_sig_key_known_now() {
                    self.recheck_list_sig();
                }
                let card_list_by_it = {
                    let st = self.st.borrow();
                    let keys = st.prefs.keys(&self.vibeware);
                    st.view == View::One && st.one.as_ref().is_some_and(|o| o.list_key.is_some_and(|id| keys.iter().any(|k| k.id == id)) && matches!(o.facts.list_sig, Some(Outcome::UnknownKey { .. })))
                };
                if card_list_by_it {
                    self.again();
                } else {
                    self.recheck_signature();
                }
            }
            Msg::CertRead { epoch, seq, purpose, path, result, prep, companion, took } => self.cert_read(epoch, seq, purpose, path, result, prep, companion, took),
            Msg::CertChain { epoch, seq, index, online, result } => self.cert_chain(epoch, seq, index, online, result),
            Msg::NotForCert { seq, path } => {
                let ours = {
                    let mut st = self.st.borrow_mut();
                    let ours = st.cert_side == Some(seq);
                    if ours {
                        st.cert_side = None;
                    }
                    ours
                };
                if ours {
                    self.open_plain(vec![path], None);
                }
            }
            Msg::PrefsGarbled => self.toast("prefs.json was damaged: it is kept as prefs.json.broken, and this window's settings are saved in its place", ToastKind::Error),
        }
    }

    // ---------- opening ----------

    /// Files or folders dropped, picked, sent from Explorer or named on the command line.
    /// `expected`: a value for the file (the command line's second argument).
    pub fn open_paths(self: &Rc<Self>, paths: Vec<PathBuf>, expected: Option<Expected>) {
        if paths.is_empty() {
            return;
        }
        // One file dropped on an open certificate: read first; a file of private keys only is
        // compared with the certificate, anything else opens in its place (`cert_read`).
        let on_cert = {
            let st = self.st.borrow();
            st.view == View::Cert && paths.len() == 1 && expected.is_none() && st.cert.as_ref().is_some_and(|c| c.has_entries()) && paths[0].file_name().is_some_and(cert::is_cert_name)
        };
        if on_cert {
            let (epoch, seq) = {
                let mut st = self.st.borrow_mut();
                st.cert_jobs += 1;
                st.cert_side = Some(st.cert_jobs);
                (st.epoch, st.cert_jobs)
            };
            self.read_cert(epoch, seq, paths[0].clone(), None, CertFor::Dropped, Vec::new());
            return;
        }
        self.open_plain(paths, expected);
    }

    /// Open as anything dropped: classified on a worker, then the view it calls for.
    fn open_plain(self: &Rc<Self>, paths: Vec<PathBuf>, expected: Option<Expected>) {
        let epoch = self.begin();
        {
            let mut st = self.st.borrow_mut();
            st.opening = true;
            st.source = paths.clone();
        }
        self.push_all();
        let send = self.send();
        std::thread::spawn(move || {
            let result = classify(paths);
            send(Msg::Classified { epoch, result, expected });
        });
    }

    /// A new generation: whatever runs for the old one stops and its answers are dropped.
    fn begin(&self) -> u64 {
        let mut st = self.st.borrow_mut();
        st.epoch += 1;
        if let Some(o) = st.one.take() {
            o.cancel.store(true, Ordering::Relaxed);
        }
        st.cert = None;
        st.cert_side = None;
        st.windows_pending = false;
        let epoch = st.epoch;
        drop(st);
        self.cert_rows.set_vec(Vec::new());
        epoch
    }

    fn stop_list(&self) {
        let mut st = self.st.borrow_mut();
        st.list_epoch += 1;
        if let Some(l) = st.list.take() {
            l.cancel.store(true, Ordering::Relaxed);
        }
        if let Some(c) = st.planning.take() {
            c.store(true, Ordering::Relaxed);
        }
    }

    fn classified(self: &Rc<Self>, epoch: u64, result: Result<Opened, String>, expected: Option<Expected>) {
        if self.st.borrow().epoch != epoch {
            return;
        }
        self.st.borrow_mut().opening = false;
        match result {
            Err(e) => {
                {
                    // What was open is gone (a new open replaces it): the list if there is one.
                    let mut st = self.st.borrow_mut();
                    if st.view == View::One {
                        st.view = if st.list.is_some() { View::List } else { View::Empty };
                    }
                }
                self.push_all();
                self.toast(format!("Could not open {e}"), ToastKind::Error);
            }
            // A certificate file with nothing to compare it with: the certificate view. With a
            // value (pasted first, the command line's, a checksum file's, one beside it or a
            // signature beside it) it is hashed as before, as `--check` does.
            Ok(Opened::One(p, None, false)) if expected.is_none() && self.st.borrow().pre.is_empty() && p.file_name().is_some_and(cert::is_cert_name) => {
                self.start_cert(p);
            }
            Ok(Opened::One(p, listed, _)) => {
                self.stop_list();
                self.start_one(epoch, p, expected, listed);
            }
            Ok(Opened::Folder { root, sums, note }) => {
                self.start_list(epoch, Some(root), sums, Vec::new());
                if let Some(note) = note {
                    self.toast(minisign::clean(&format!("{note}. The files are hashed without it."), 600), ToastKind::Error);
                }
            }
            Ok(Opened::Many(paths)) => {
                self.start_list(epoch, None, None, paths);
            }
        }
    }

    fn start_one(self: &Rc<Self>, epoch: u64, path: PathBuf, argument: Option<Expected>, listed: Option<(Expected, PathBuf)>) {
        let (want, sig_keys) = {
            let mut st = self.st.borrow_mut();
            let mut one = One::new(path.clone());
            one.argument = argument;
            one.from_list = st.list.is_some() && st.view == View::List;
            one.listed = listed.clone();
            let from_list = one.from_list;
            // A hash pasted before any file: it is this file's Expected.
            if !st.pre.is_empty() && !from_list {
                one.typed = std::mem::take(&mut st.pre);
                one.typed_read = expected::parse_pasted(&one.typed, Some(&one.facts.name));
                st.pre_read = Pasted::Empty;
                st.pre_seq += 1;
            }
            one.choose_expected();
            let mut want = st.prefs.algos();
            if let Some((e, _)) = &one.facts.expected {
                want.push(e.algo);
            }
            one.pass_seq = 1;
            one.passing = Some((want.clone(), Instant::now()));
            st.one = Some(one);
            st.view = View::One;
            st.windows_pending = true;
            st.expected_seq += 1;
            (want, st.prefs.keys(&self.vibeware))
        };
        self.push_all();
        let cancel = self.st.borrow().one.as_ref().unwrap().cancel.clone();
        let send = self.send();
        let p = path.clone();
        std::thread::spawn(move || {
            let g = inspect::gather(&p);
            // The checksum file a value comes from (the list it was opened from first, as
            // `choose_expected` ranks them), and its own signature over bytes that still give
            // this file that value (by its name: the list view keeps a value it read earlier).
            let list_sig = g.as_ref().ok().and_then(|g| {
                let (e, list) = listed.or_else(|| g.sidecar.as_ref().map(|f| (Expected { algo: f.entry.algo, hex: f.entry.hex.clone() }, f.path.clone())))?;
                sums::list_signature(&list, &sig_keys, &|s| sums::gives(&p, &list, s, &e)).map(Box::new)
            });
            let ok = g.clone().ok();
            send(Msg::Gathered { epoch, result: g, list_sig });
            let Some(g) = ok else { return };
            // The checksum file's algorithm is computed in this same pass, and its other lines'
            // for this file.
            let mut algos = want;
            if let Some(f) = &g.sidecar {
                algos.push(f.entry.algo);
                algos.extend(f.others.iter().map(|o| o.algo));
            }
            let sig = match &g.signature {
                SigFile::Read { text, .. } => Some(text.clone()),
                _ => None,
            };
            let mut last = Instant::now() - Duration::from_secs(1);
            let s2 = send.clone();
            let t0 = Instant::now();
            let pass = inspect::pass(&p, g.exact_name.as_deref(), &algos, sig.as_deref(), &sig_keys, &cancel, &mut |done, total| {
                if last.elapsed() >= Duration::from_millis(100) || done == total {
                    last = Instant::now();
                    s2(Msg::Progress { epoch, seq: 1, done, total });
                }
            });
            send(Msg::Passed { epoch, seq: 1, pass, took: t0.elapsed() });
        });
        let send = self.send();
        std::thread::spawn(move || {
            let verdict = crate::authenticode::check(&path);
            send(Msg::Windows { epoch, verdict });
        });
    }

    fn gathered(self: &Rc<Self>, epoch: u64, result: Result<Gathered, String>, list_sig: Option<Box<(Outcome, Option<[u8; 8]>)>>) {
        let list_sig = list_sig.map(|b| *b);
        let added_meanwhile = {
            let mut st = self.st.borrow_mut();
            if st.epoch != epoch {
                return;
            }
            let keys = st.prefs.keys(&self.vibeware);
            let Some(o) = st.one.as_mut() else { return };
            // A key removed while the list's signature was being checked is not trusted; one
            // added meanwhile has it checked again (below).
            o.list_key = list_sig.as_ref().and_then(|(_, id)| *id);
            let known = |id: &[u8; 8]| keys.iter().any(|k| k.id == *id);
            let added_meanwhile = matches!(&list_sig, Some((Outcome::UnknownKey { .. }, Some(id))) if known(id));
            o.facts.list_sig = list_sig.map(|(s, id)| match id {
                Some(id) if by_key(&s) && !known(&id) => Outcome::UnknownKey { id: minisign::id_text(&id) },
                _ => s,
            });
            match result {
                Err(e) => {
                    o.facts.error = Some(e);
                    o.passing = None;
                }
                Ok(g) => {
                    o.sidecar = g.sidecar.as_ref().map(|f| (Expected { algo: f.entry.algo, hex: f.entry.hex.clone() }, f.path.clone()));
                    o.facts.sig = match &g.signature {
                        SigFile::None => Sig::None,
                        SigFile::Unreadable { why, .. } => Sig::Unreadable(why.clone()),
                        SigFile::Pgp { .. } => Sig::Pgp,
                        SigFile::Read { .. } => Sig::Pending,
                    };
                    o.sig_key = match &g.signature {
                        SigFile::Read { text, .. } => minisign::key_id_of(text),
                        _ => None,
                    };
                    o.facts.expected_unread = g.sidecar_unread.clone();
                    o.gathered = Some(g);
                    o.choose_expected();
                }
            }
            added_meanwhile
        };
        self.push_one();
        if added_meanwhile {
            self.again();
        }
    }

    fn passed(self: &Rc<Self>, epoch: u64, seq: u64, pass: Pass, took: Duration) {
        let again = {
            let mut st = self.st.borrow_mut();
            if st.epoch != epoch {
                return;
            }
            if st.one.as_ref().is_none_or(|o| o.pass_seq != seq) {
                return;
            }
            let o = st.one.as_mut().unwrap();
            o.passing = None;
            o.facts.progress = None;
            let keys = st.prefs.keys(&self.vibeware);
            let Some(o) = st.one.as_mut() else { return };
            match pass.hashed {
                // An earlier pass read other bytes (the file was replaced or grew since): no
                // answer mixes two files.
                Ok(h) if matches!(&o.facts.hashed, Some(Ok(old)) if (old.bytes, old.modified, old.id) != (h.bytes, h.modified, h.id)) => {
                    o.facts.hashed = Some(Err(HashError::Changed));
                    if !matches!(o.facts.sig, Sig::None | Sig::Pgp) {
                        o.facts.sig = Sig::Unreadable("not checked: the file changed since it was first read".into());
                    }
                }
                Ok(h) => {
                    o.took = Some((took, h.bytes));
                    // Merge with what an earlier pass computed.
                    let mut digests = match &o.facts.hashed {
                        Some(Ok(old)) => old.digests.clone(),
                        _ => Vec::new(),
                    };
                    for (a, d) in h.digests {
                        digests.retain(|(x, _)| *x != a);
                        digests.push((a, d));
                    }
                    digests.sort_by_key(|(a, _)| *a);
                    o.facts.hashed = Some(Ok(Hashed { digests, bytes: h.bytes, modified: h.modified, id: h.id }));
                    if let Some(s) = pass.signature {
                        // A key removed while the signature was being checked is not trusted.
                        let gone = !matches!(s, Outcome::UnknownKey { .. } | Outcome::Unsupported(_)) && o.sig_key.is_some_and(|id| !keys.iter().any(|k| k.id == id));
                        o.facts.sig = Sig::Done(if gone { Outcome::UnknownKey { id: minisign::id_text(&o.sig_key.unwrap()) } } else { s });
                    }
                }
                Err(e) => {
                    // A pass for more algorithms that failed: what was computed stays wrong now
                    // too (the file changed or went), so the failure is the answer.
                    if o.facts.sig == Sig::Pending {
                        o.facts.sig = Sig::Unreadable(match e {
                            HashError::Cancelled => "not checked: stopped".into(),
                            _ => "not checked: the file could not be read".into(),
                        });
                    }
                    o.facts.hashed = Some(Err(e));
                }
            }
            o.settle_lines();
            // Windows' answer is for one file too: both stand only when it is this one.
            o.facts.tie();
            true
        };
        if again {
            self.push_one();
            self.need_algos();
            // A key added while this pass ran: its signature now.
            self.recheck_signature();
        }
    }

    /// Start a pass for algorithms the Expected value or the toggles want and no pass computed.
    fn need_algos(self: &Rc<Self>) {
        let job = {
            let mut st = self.st.borrow_mut();
            let wanted_prefs = st.prefs.algos();
            let epoch = st.epoch;
            let Some(o) = st.one.as_mut() else { return };
            if o.passing.is_some() || o.gathered.is_none() || !matches!(o.facts.hashed, Some(Ok(_))) {
                return;
            }
            let have = o.computed();
            let mut want: Vec<Algo> = wanted_prefs;
            if let Some((e, _)) = &o.facts.expected {
                want.push(e.algo);
            }
            want.retain(|a| !have.contains(a));
            want.sort();
            want.dedup();
            if want.is_empty() {
                return;
            }
            o.pass_seq += 1;
            o.passing = Some((want.clone(), Instant::now()));
            o.cancel = Arc::new(AtomicBool::new(false));
            (epoch, o.pass_seq, o.path.clone(), want, o.cancel.clone())
        };
        self.push_one();
        let (epoch, seq, path, want, cancel) = job;
        let send = self.send();
        std::thread::spawn(move || {
            let mut last = Instant::now() - Duration::from_secs(1);
            let s2 = send.clone();
            let t0 = Instant::now();
            let pass = inspect::pass(&path, None, &want, None, &[], &cancel, &mut |done, total| {
                if last.elapsed() >= Duration::from_millis(100) || done == total {
                    last = Instant::now();
                    s2(Msg::Progress { epoch, seq, done, total });
                }
            });
            send(Msg::Passed { epoch, seq, pass, took: t0.elapsed() });
        });
    }

    /// The signature again (a key was added that it was made with).
    fn recheck_signature(self: &Rc<Self>) {
        let job = {
            let mut st = self.st.borrow_mut();
            let keys = st.prefs.keys(&self.vibeware);
            let epoch = st.epoch;
            let Some(o) = st.one.as_mut() else { return };
            let Some(g) = &o.gathered else { return };
            let SigFile::Read { text, .. } = &g.signature else { return };
            // Only for a signature whose key is known now, once no pass runs (`passed` calls again).
            if !matches!(&o.facts.sig, Sig::Done(Outcome::UnknownKey { .. })) || o.passing.is_some() || !o.sig_key.is_some_and(|id| keys.iter().any(|k| k.id == id)) {
                return;
            }
            let text = text.clone();
            let exact = g.exact_name.clone();
            o.facts.sig = Sig::Pending;
            o.pass_seq += 1;
            o.passing = Some((vec![Algo::Sha256], Instant::now()));
            o.cancel = Arc::new(AtomicBool::new(false));
            (epoch, o.pass_seq, o.path.clone(), text, exact, keys, o.cancel.clone())
        };
        self.push_one();
        let (epoch, seq, path, text, exact, keys, cancel) = job;
        let send = self.send();
        std::thread::spawn(move || {
            let s2 = send.clone();
            let mut last = Instant::now() - Duration::from_secs(1);
            let t0 = Instant::now();
            let pass = inspect::pass(&path, exact.as_deref(), &[Algo::Sha256], Some(&text), &keys, &cancel, &mut |done, total| {
                if last.elapsed() >= Duration::from_millis(100) || done == total {
                    last = Instant::now();
                    s2(Msg::Progress { epoch, seq, done, total });
                }
            });
            send(Msg::Passed { epoch, seq, pass, took: t0.elapsed() });
        });
    }

    // ---------- many files ----------

    fn start_list(self: &Rc<Self>, epoch: u64, root: Option<PathBuf>, sums: Option<(PathBuf, expected::Sums)>, paths: Vec<PathBuf>) {
        self.stop_list();
        let cancel = Arc::new(AtomicBool::new(false));
        let list_epoch = {
            let mut st = self.st.borrow_mut();
            st.view = View::List;
            st.opening = true;
            st.planning = Some(cancel.clone());
            st.list_epoch
        };
        self.rows_model.set_vec(Vec::new());
        self.push_all();
        let send = self.send();
        let c2 = cancel.clone();
        std::thread::spawn(move || {
            let result = plan_list(root, sums, paths, &c2).map(|(mut l, t)| {
                l.cancel = c2.clone();
                (l, t)
            });
            send(Msg::Planned { epoch: list_epoch, result });
        });
        let _ = epoch;
    }

    fn planned(self: &Rc<Self>, epoch: u64, result: Result<(List, String), String>) {
        if self.st.borrow().list_epoch != epoch {
            return;
        }
        {
            let mut st = self.st.borrow_mut();
            st.opening = false;
            st.planning = None;
        }
        let (list, note) = match result {
            Ok(x) => x,
            Err(e) => {
                {
                    let mut st = self.st.borrow_mut();
                    st.view = View::Empty;
                }
                self.push_all();
                self.toast(format!("Could not list the files: {e}"), ToastKind::Error);
                return;
            }
        };
        let jobs: Vec<(usize, PathBuf, Algo, u64)> = list
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r.hashable())
            .map(|(i, r)| {
                let algo = r.expected.as_ref().map_or(Algo::Sha256, |e| e.algo);
                (i, r.path.clone().unwrap(), algo, r.size.unwrap_or(0))
            })
            .collect();
        let cancel = list.cancel.clone();
        // The list's own signature is checked when the hashing is done, over its lines read again.
        let sig_job = {
            let mut st = self.st.borrow_mut();
            let keys = st.prefs.keys(&self.vibeware);
            let job = list.sums.clone().zip(list.lines.clone()).map(|(p, lines)| (p, lines, keys));
            st.list = Some(List { running: !jobs.is_empty(), started: Instant::now(), ..list });
            job
        };
        self.push_all();
        if !note.is_empty() {
            self.toast(note, ToastKind::Info);
        }
        if jobs.is_empty() {
            // Nothing to hash (every listed file is missing or refused): the list's own signature
            // is checked all the same, and with it the view says that none checked out.
            self.recheck_list_sig();
            return;
        }
        let send = self.send();
        std::thread::spawn(move || {
            // Four readers take the files in order. Small files go four at once (opening a file
            // costs more than reading it, above all with an antivirus scanning each open); a big
            // one is read by one reader at a time, so a disk never seeks between two big reads.
            let jobs = Arc::new(jobs);
            let next = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let pending: Arc<std::sync::Mutex<Vec<Update>>> = Arc::default();
            let bytes = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let read = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let big_lock = Arc::new(std::sync::Mutex::new(()));
            let readers: Vec<_> = (0..4)
                .map(|_| {
                    let read = read.clone();
                    let (jobs, next, pending, bytes, big_lock, cancel, send) = (jobs.clone(), next.clone(), pending.clone(), bytes.clone(), big_lock.clone(), cancel.clone(), send.clone());
                    std::thread::spawn(move || {
                        loop {
                            if cancel.load(Ordering::Relaxed) {
                                return;
                            }
                            let k = next.fetch_add(1, Ordering::SeqCst);
                            let Some(&(i, ref path, algo, size)) = jobs.get(k) else { return };
                            let algos = list_algos(algo);
                            let big = size >= hash::BLOCK as u64;
                            let _one_big = big.then(|| big_lock.lock().unwrap_or_else(|e| e.into_inner()));
                            let shows = size >= 64 << 20;
                            let mut lastp = Instant::now();
                            let base = bytes.load(Ordering::Relaxed);
                            let mut file_read = 0;
                            let r = hash::hash_file(path, algos, None, &cancel, &mut |done, total| {
                                file_read = done;
                                // A big file shows its own progress, at most ten times a second.
                                if shows && lastp.elapsed() >= Duration::from_millis(100) && total > 0 {
                                    lastp = Instant::now();
                                    send(Msg::ListUpdate { epoch, updates: vec![(i, RowState::Hashing((done * 100 / total) as u8), None, None, None)], bytes: base + done });
                                }
                            });
                            read.fetch_add(file_read, Ordering::Relaxed);
                            let u = match r {
                                Ok(h) => {
                                    let sha = h.get(Algo::Sha256).map(String::from);
                                    let other = algos.get(1).and_then(|a| h.get(*a)).map(String::from);
                                    (i, RowState::Hashed, sha, other, Some((h.bytes, h.modified, h.id)))
                                }
                                Err(HashError::Cancelled) => return,
                                Err(e) => (i, RowState::Failed(e.to_string()), None, None, None),
                            };
                            bytes.fetch_add(size, Ordering::Relaxed);
                            pending.lock().unwrap_or_else(|e| e.into_inner()).push(u);
                        }
                    })
                })
                .collect();
            // The results go to the window in batches, ten a second at most: one wake per batch.
            let flush = || {
                let batch = std::mem::take(&mut *pending.lock().unwrap_or_else(|e| e.into_inner()));
                if !batch.is_empty() {
                    send(Msg::ListUpdate { epoch, updates: batch, bytes: bytes.load(Ordering::Relaxed) });
                }
            };
            while readers.iter().any(|r| !r.is_finished()) {
                std::thread::sleep(Duration::from_millis(100));
                flush();
            }
            for r in readers {
                let _ = r.join();
            }
            flush();
            if let Some((p, lines, keys)) = sig_job {
                let sig = sums::list_signature(&p, &keys, &|now| now == &*lines).map(Box::new);
                send(Msg::ListSig { epoch, sig });
            }
            send(Msg::ListDone { epoch, stopped: cancel.load(Ordering::Relaxed), bytes_read: read.load(Ordering::Relaxed) });
        });
    }

    fn list_update(self: &Rc<Self>, epoch: u64, updates: Vec<Update>, bytes: u64) {
        let changed: Vec<(usize, ListRow)> = {
            let mut st = self.st.borrow_mut();
            if st.list_epoch != epoch {
                return;
            }
            let Some(l) = st.list.as_mut() else { return };
            l.bytes_done = bytes;
            let verified = l.verified();
            let mut out = Vec::new();
            for (i, state, sha, other, at) in updates {
                let Some(r) = l.rows.get_mut(i) else { continue };
                r.state = match state {
                    RowState::Hashed => {
                        r.sha256 = sha;
                        r.other = other;
                        r.hashed_at = at;
                        match &r.expected {
                            Some(e) => {
                                let got = if e.algo == Algo::Sha256 { r.sha256.as_deref() } else { r.other.as_deref() };
                                match got {
                                    Some(g) if expected::compare(e, g).matches => RowState::Match,
                                    _ => RowState::Mismatch,
                                }
                            }
                            None => RowState::Hashed,
                        }
                    }
                    s => s,
                };
                out.push((i, row_ui(r, l.hash_algo, verified)));
            }
            out
        };
        for (i, r) in changed {
            if i < self.rows_model.row_count() {
                self.rows_model.set_row_data(i, r);
            }
        }
        self.push_list(false);
    }

    /// The list's own signature arrived. A key removed while it was checked is not trusted; one
    /// added meanwhile has it checked again.
    fn list_sig(self: &Rc<Self>, epoch: u64, sig: ListSig) {
        let added_meanwhile = {
            let mut st = self.st.borrow_mut();
            if st.list_epoch != epoch {
                return;
            }
            let keys = st.prefs.keys(&self.vibeware);
            let Some(l) = st.list.as_mut() else { return };
            let known = |id: &[u8; 8]| keys.iter().any(|k| k.id == *id);
            let added_meanwhile = matches!(&sig, Some((Outcome::UnknownKey { .. }, Some(id))) if known(id));
            l.sig = Some(sig.map(|(s, id)| match id {
                Some(i) if by_key(&s) && !known(&i) => (Outcome::UnknownKey { id: minisign::id_text(&i) }, id),
                _ => (s, id),
            }));
            l.sig_checking = false;
            added_meanwhile
        };
        self.push_list(true);
        if added_meanwhile {
            self.recheck_list_sig();
        }
    }

    /// The list's signature was checked without the key it names, and that key is known now
    /// (added while the files were hashed, or read late from prefs.json).
    fn list_sig_key_known_now(&self) -> bool {
        let st = self.st.borrow();
        let keys = st.prefs.keys(&self.vibeware);
        st.list.as_ref().is_some_and(|l| matches!(&l.sig, Some(Some((Outcome::UnknownKey { .. }, Some(id)))) if keys.iter().any(|k| k.id == *id)))
    }

    /// The list's own signature again, over its lines read again (a key was added that it names).
    /// Not while the files are hashed or it is being checked: the hashing's end (`Msg::ListDone`)
    /// and the answer (`list_sig`) each look again for a key known since.
    fn recheck_list_sig(self: &Rc<Self>) {
        let job = {
            let mut st = self.st.borrow_mut();
            let keys = st.prefs.keys(&self.vibeware);
            let epoch = st.list_epoch;
            let Some(l) = st.list.as_mut() else { return };
            let (Some(p), Some(lines)) = (l.sums.clone(), l.lines.clone()) else { return };
            if l.running || l.sig_checking {
                return;
            }
            l.sig_checking = true;
            (epoch, p, lines, keys)
        };
        let (epoch, p, lines, keys) = job;
        let send = self.send();
        std::thread::spawn(move || {
            let sig = sums::list_signature(&p, &keys, &|now| now == &*lines).map(Box::new);
            send(Msg::ListSig { epoch, sig });
        });
    }

    // ---------- the user ----------

    fn browse(self: &Rc<Self>) {
        let picked = (self.pick_files)();
        if !picked.is_empty() {
            self.open_paths(picked, None);
        }
    }

    fn browse_sums(self: &Rc<Self>) {
        if let Some(p) = (self.pick_sums)() {
            self.open_paths(vec![p], None);
        }
    }

    /// Back to the empty window.
    pub fn close(self: &Rc<Self>) {
        self.begin();
        self.stop_list();
        {
            let mut st = self.st.borrow_mut();
            st.view = View::Empty;
            st.opening = false;
        }
        self.rows_model.set_vec(Vec::new());
        self.push_all();
    }

    /// The same again: the open file (keeping what was typed), or the list's source.
    fn again(self: &Rc<Self>) {
        let (view, one) = {
            let st = self.st.borrow();
            (st.view, st.one.as_ref().map(|o| (o.path.clone(), o.typed.clone(), o.argument.clone(), o.listed.clone(), o.from_list)))
        };
        match (view, one) {
            (View::One, Some((path, typed, argument, listed, from_list))) => {
                let epoch = self.begin();
                self.start_one(epoch, path, argument, listed);
                {
                    let mut st = self.st.borrow_mut();
                    if let Some(o) = st.one.as_mut() {
                        o.from_list = from_list;
                        o.typed_read = expected::parse_pasted(&typed, Some(&o.facts.name));
                        o.typed = typed;
                        o.choose_expected();
                    }
                    st.expected_seq += 1;
                }
                self.push_all();
            }
            (View::List, _) => {
                let source = self.st.borrow().source.clone();
                self.open_paths(source, None);
            }
            (View::Cert, _) => {
                let path = self.st.borrow().cert.as_ref().map(|c| c.path.clone());
                if let Some(p) = path {
                    self.begin();
                    self.start_cert(p);
                }
            }
            _ => {}
        }
    }

    fn back(self: &Rc<Self>) {
        let has_list = self.st.borrow().list.is_some();
        if !has_list {
            return;
        }
        self.begin();
        self.st.borrow_mut().view = View::List;
        self.push_all();
    }

    /// Stop reading: the one file's pass, or the list's hashing.
    fn stop(self: &Rc<Self>) {
        let st = self.st.borrow();
        match st.view {
            View::One => {
                if let Some(o) = &st.one {
                    o.cancel.store(true, Ordering::Relaxed);
                }
            }
            View::List => {
                if let Some(l) = &st.list {
                    l.cancel.store(true, Ordering::Relaxed);
                }
            }
            View::Empty | View::Cert => {}
        }
    }

    fn row_open(self: &Rc<Self>, i: usize) {
        let (path, expected, sums_path) = {
            let st = self.st.borrow();
            let Some(l) = &st.list else { return };
            let Some(r) = l.rows.get(i) else { return };
            let Some(p) = &r.path else { return };
            (p.clone(), r.expected.clone(), l.sums.clone())
        };
        let epoch = self.begin();
        // The list's value for it, said as coming from the list's checksum file.
        let listed = expected.zip(sums_path);
        self.start_one(epoch, path, None, listed);
    }

    fn pre_edited(self: &Rc<Self>, t: String, from_code: bool) {
        {
            let mut st = self.st.borrow_mut();
            st.pre_read = expected::parse_pasted(&t, None);
            st.pre = t;
            if from_code {
                st.pre_seq += 1;
            }
        }
        self.push_empty();
    }

    fn paste_into_pre(self: &Rc<Self>) {
        match (self.paste)() {
            Some(t) => self.pre_edited(t.trim().to_string(), true),
            None => self.toast("The clipboard holds no text", ToastKind::Info),
        }
    }

    fn expected_edited(self: &Rc<Self>, t: String, from_code: bool) {
        {
            let mut st = self.st.borrow_mut();
            let prefs_algos = st.prefs.algos();
            let Some(o) = st.one.as_mut() else { return };
            o.typed_read = expected::parse_pasted(&t, Some(&o.facts.name));
            o.typed = t;
            o.choose_expected();
            // Typing passes through MD5's and SHA-1's lengths: a pass started for a value that is
            // gone gives way (the first pass, with the signature, always runs to its end).
            let mut wanted = prefs_algos;
            if let Some((e, _)) = &o.facts.expected {
                wanted.push(e.algo);
            }
            if o.pass_seq > 1 && o.passing.as_ref().is_some_and(|(a, _)| a.iter().any(|x| !wanted.contains(x))) {
                o.cancel.store(true, Ordering::Relaxed);
                o.pass_seq += 1;
                o.passing = None;
                o.facts.progress = None;
            }
            if from_code {
                st.expected_seq += 1;
            }
        }
        self.push_one();
        self.need_algos();
        // A pass that gave way may have been the one a recheck was waiting for.
        self.recheck_signature();
    }

    fn paste_into_expected(self: &Rc<Self>) {
        match (self.paste)() {
            Some(t) => self.expected_edited(t.trim().to_string(), true),
            None => self.toast("The clipboard holds no text", ToastKind::Info),
        }
    }

    fn hash_toggled(self: &Rc<Self>, i: i32, v: bool) {
        self.remember(move |p| match i {
            1 => p.sha512 = v,
            2 => p.sha1 = v,
            _ => p.md5 = v,
        });
        self.push_one();
        self.need_algos();
    }

    fn reveal_file(self: &Rc<Self>) {
        let p = {
            let st = self.st.borrow();
            if st.view == View::Cert { st.cert.as_ref().map(|c| c.path.clone()) } else { st.one.as_ref().map(|o| o.path.clone()) }
        };
        if let Some(p) = p
            && let Err(e) = (self.reveal)(&p)
        {
            self.toast(e, ToastKind::Error);
        }
    }

    fn window_key(self: &Rc<Self>, t: &str, ctrl: bool, _shift: bool) -> bool {
        if !ctrl {
            return false;
        }
        let view = self.st.borrow().view;
        match t.to_ascii_lowercase().as_str() {
            "o" => {
                self.browse();
                true
            }
            "v" => {
                match view {
                    View::One => self.paste_into_expected(),
                    View::Empty => self.paste_into_pre(),
                    View::Cert => self.paste_on_cert(),
                    View::List => {}
                }
                true
            }
            "c" if view == View::Cert => {
                if self.cert_copy_details() {
                    self.toast("Details copied", ToastKind::Ok);
                }
                true
            }
            "c" => {
                let h = self.st.borrow().one.as_ref().and_then(|o| o.facts.digest(Algo::Sha256).map(String::from));
                match (view, h) {
                    (View::One, Some(h)) => {
                        if self.copy_text(&h) {
                            self.toast("SHA-256 copied", ToastKind::Ok);
                        }
                        true
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }

    /// Ctrl+V on a certificate: a hash pasted is what the file is compared with, so it is hashed
    /// with it as Expected, as Ctrl+V does in the empty window; anything else
    /// is said.
    fn paste_on_cert(self: &Rc<Self>) {
        let Some(name) = self.st.borrow().cert.as_ref().and_then(|c| c.path.file_name()).map(|n| n.to_string_lossy().to_string()) else { return };
        match (self.paste)().map(|t| t.trim().to_string()) {
            None => self.toast("The clipboard holds no text", ToastKind::Info),
            Some(t) => match expected::parse_pasted(&t, Some(&name)) {
                Pasted::Value { .. } => {
                    self.st.borrow_mut().pre = t;
                    self.hash_file();
                }
                Pasted::Empty => self.toast("The clipboard holds no text", ToastKind::Info),
                Pasted::Invalid(why) => self.toast(format!("Ctrl+V pastes a hash to compare the file with, and the clipboard holds none: {why}"), ToastKind::Error),
            },
        }
    }

    // ---------- a certificate file ----------

    /// The certificate view for `path` (the epoch is already the new one).
    fn start_cert(self: &Rc<Self>, path: PathBuf) {
        self.stop_list();
        let (epoch, seq) = {
            let mut st = self.st.borrow_mut();
            st.cert_jobs += 1;
            let seq = st.cert_jobs;
            st.cert = Some(CertState::new(path.clone(), seq));
            st.view = View::Cert;
            (st.epoch, seq)
        };
        self.push_all();
        self.read_cert(epoch, seq, path, None, CertFor::View, Vec::new());
    }

    /// Read a certificate file on a worker; `password` (a PFX's) is wiped once used. `extra`:
    /// keys dropped on the view before (the entry they match is shown first).
    fn read_cert(&self, epoch: u64, seq: u64, path: PathBuf, password: Option<zeroize::Zeroizing<String>>, purpose: CertFor, extra: Vec<cert::KeyFound>) {
        let send = self.send();
        std::thread::spawn(move || {
            let t0 = Instant::now();
            // By its exact name (`end.` is not `end`), as every other open.
            let path = crate::host::exact(&path);
            // Dropped on a certificate by its name only: a folder named `certs.pem` is a folder.
            if purpose == CertFor::Dropped && std::fs::metadata(&path).is_ok_and(|m| !m.is_file()) {
                send(Msg::NotForCert { seq, path });
                return;
            }
            let mut result = cert::read_file(&path).map(|bytes| cert::inspect(&bytes, password.as_ref().map(|p| p.as_str())));
            drop(password);
            let prep = match &mut result {
                Ok(ins) if purpose != CertFor::Key => prepare(ins, &extra, now_unix()),
                _ => Prep { shown: 0, items: Vec::new(), chainer: Err("not read".into()) },
            };
            let companion = purpose == CertFor::Dropped && companion(&path);
            send(Msg::CertRead { epoch, seq, purpose, path, result, prep, companion, took: t0.elapsed() });
        });
    }

    /// The certificate state of a read, shown (its rows set once).
    fn show_read(&self, c: &mut CertState, result: Result<cert::Inspected, String>, prep: Prep) {
        c.read = Some(result);
        c.shown = prep.shown;
        c.chainer = prep.chainer;
        c.chaining.clear();
        let shown = c.shown;
        self.cert_rows.set_vec(prep.items.into_iter().enumerate().map(|(i, (t, d, tn))| CertItem { title: t.into(), detail: d.into(), tone: tone(tn), selected: i == shown }).collect::<Vec<_>>());
    }

    #[allow(clippy::too_many_arguments)]
    fn cert_read(self: &Rc<Self>, epoch: u64, seq: u64, purpose: CertFor, path: PathBuf, result: Result<cert::Inspected, String>, prep: Prep, companion: bool, took: Duration) {
        if self.st.borrow().epoch != epoch {
            return;
        }
        let name = path.file_name().map(|n| minisign::clean(&n.to_string_lossy(), 200)).unwrap_or_default();
        if purpose == CertFor::View {
            {
                let mut st = self.st.borrow_mut();
                let Some(c) = st.cert.as_mut().filter(|c| c.seq == seq) else { return };
                c.reading = false;
                c.took = Some(took);
                c.password_status = match &result {
                    Ok(i) if i.pfx == cert::Pfx::WrongPassword && i.pfx_unsure => (Tone::Danger, "Wrong password, or the file is damaged: Windows could not open the PFX file with it".into()),
                    Ok(i) if i.pfx == cert::Pfx::WrongPassword => (Tone::Danger, "Wrong password: Windows could not open the PFX file with it".into()),
                    _ => (Tone::Neutral, String::new()),
                };
                self.show_read(c, result, prep);
            }
            self.push_cert();
            return;
        }
        // A file dropped on the certificate, or picked to match: only the newest counts.
        let has_entries = {
            let mut st = self.st.borrow_mut();
            if st.cert_side != Some(seq) {
                return;
            }
            st.cert_side = None;
            st.view == View::Cert && st.cert.as_ref().is_some_and(|c| c.has_entries())
        };
        match result {
            Ok(i) if has_entries && !i.keys.is_empty() && (purpose == CertFor::Key || i.keys_only()) => {
                {
                    let mut st = self.st.borrow_mut();
                    let Some(c) = st.cert.as_mut() else { return };
                    for mut k in i.keys {
                        k.source = format!("from {name}");
                        c.extra.push(k);
                    }
                    // What else is in it and was not read may be the key that matches.
                    c.unread.extend(i.notes.iter().map(|n| format!("in {name}, {}", minisign::clean(n, 300))));
                }
                self.push_cert();
                self.toast(format!("Compared the private key in {name} with it"), ToastKind::Info);
            }
            Ok(i) if purpose == CertFor::Key => {
                let why = if i.pfx != cert::Pfx::No {
                    "a PFX holds its own key: open the PFX to see whether its key matches its certificate".to_string()
                } else if !i.keys_not_read.is_empty() {
                    format!("its private key was not read: {}", i.keys_not_read.join("; "))
                } else {
                    "no private key VibeVerify reads is in it".into()
                };
                self.toast(format!("{name}: {why}"), ToastKind::Error);
            }
            Err(e) if purpose == CertFor::Key => self.toast(format!("Could not open {name}: {e}"), ToastKind::Error),
            // Dropped, with a hash or a signature beside it: checked as a download, as when it is
            // dropped on the empty window.
            _ if companion => {
                let epoch = self.begin();
                self.st.borrow_mut().source = vec![path.clone()];
                self.stop_list();
                self.start_one(epoch, path, None, None);
            }
            // Dropped, and not keys for it: it opens in its place, as read.
            result => {
                self.begin();
                {
                    let mut st = self.st.borrow_mut();
                    st.cert_jobs += 1;
                    let mut c = CertState::new(path.clone(), st.cert_jobs);
                    c.reading = false;
                    c.took = Some(took);
                    self.show_read(&mut c, result, prep);
                    st.cert = Some(c);
                    st.view = View::Cert;
                    st.source = vec![path];
                }
                self.push_all();
            }
        }
    }

    fn cert_chain(self: &Rc<Self>, epoch: u64, seq: u64, index: usize, online: bool, result: Result<cert::Chain, String>) {
        let failed = {
            let mut st = self.st.borrow_mut();
            if st.epoch != epoch {
                return;
            }
            let Some(c) = st.cert.as_mut().filter(|c| c.seq == seq) else { return };
            if online {
                c.online = None;
            } else {
                c.chaining.retain(|&i| i != index);
            }
            let entry = match &mut c.read {
                Some(Ok(i)) => i.entries.get_mut(index),
                _ => None,
            };
            match (result, entry) {
                (Ok(chain), Some(e)) => {
                    e.chain = Some(Ok(chain));
                    None
                }
                // Look online failed: the offline chain stays, the failure is told.
                (Err(why), _) if online => Some(why),
                (Err(why), Some(e)) => {
                    e.chain = Some(Err(why));
                    None
                }
                _ => None,
            }
        };
        self.push_cert();
        if let Some(why) = failed {
            self.toast(format!("Could not look online: {why}"), ToastKind::Error);
        }
    }

    /// "Inspect as certificate": the open file (a certificate file hashed as a download) in the
    /// certificate view.
    fn inspect_as_cert(self: &Rc<Self>) {
        let Some(p) = self.st.borrow().one.as_ref().map(|o| o.path.clone()) else { return };
        self.begin();
        self.st.borrow_mut().source = vec![p.clone()];
        self.start_cert(p);
    }

    /// "Inspect a certificate…": a file picked opens in the certificate view, whatever its name.
    fn inspect_cert(self: &Rc<Self>) {
        let Some(p) = (self.pick_cert)(false) else { return };
        self.begin();
        self.st.borrow_mut().source = vec![p.clone()];
        self.start_cert(p);
    }

    /// "Hash this file": the certificate file in the one-file view, as a download.
    fn hash_file(self: &Rc<Self>) {
        let Some(p) = self.st.borrow().cert.as_ref().map(|c| c.path.clone()) else { return };
        let epoch = self.begin();
        self.start_one(epoch, p, None, None);
    }

    /// A row clicked: that entry shown; its chain built on a worker if it has none yet (one
    /// store per file). Two rows change, not the list.
    fn cert_select(self: &Rc<Self>, i: usize) {
        let job = {
            let mut st = self.st.borrow_mut();
            let epoch = st.epoch;
            let Some(c) = st.cert.as_mut() else { return };
            let Some(Ok(ins)) = &mut c.read else { return };
            let Some(e) = ins.entries.get_mut(i) else { return };
            let job = if e.kind == cert::Kind::Certificate && e.chain.is_none() && !c.chaining.contains(&i) {
                match &c.chainer {
                    Ok(ch) => Some((epoch, c.seq, ch.clone(), e.der.clone())),
                    Err(why) => {
                        e.chain = Some(Err(why.clone()));
                        None
                    }
                }
            } else {
                None
            };
            if job.is_some() {
                c.chaining.push(i);
            }
            let old = std::mem::replace(&mut c.shown, i);
            for (k, sel) in [(old, false), (i, true)] {
                if let Some(mut row) = self.cert_rows.row_data(k) {
                    row.selected = sel;
                    self.cert_rows.set_row_data(k, row);
                }
            }
            job
        };
        self.push_cert();
        if let Some((epoch, seq, ch, der)) = job {
            let send = self.send();
            std::thread::spawn(move || {
                let result = ch.chain(&der, false);
                send(Msg::CertChain { epoch, seq, index: i, online: false, result });
            });
        }
    }

    /// A PFX's password: one import on a worker, the field emptied at once.
    fn cert_password(self: &Rc<Self>, text: String) {
        let text = zeroize::Zeroizing::new(text);
        if let Some(ui) = self.ui() {
            ui.set_c_password_text("".into());
        }
        let job = {
            let mut st = self.st.borrow_mut();
            let epoch = st.epoch;
            st.cert_jobs += 1;
            let seq = st.cert_jobs;
            let Some(c) = st.cert.as_mut() else { return };
            if c.reading || !matches!(&c.read, Some(Ok(i)) if matches!(i.pfx, cert::Pfx::Locked | cert::Pfx::WrongPassword)) {
                return;
            }
            if text.is_empty() {
                c.password_status = (Tone::Warn, "Type the password first".into());
                None
            } else {
                c.seq = seq;
                c.reading = true;
                c.password_status = (Tone::Busy, "Opening…".into());
                Some((epoch, seq, c.path.clone(), c.extra.clone()))
            }
        };
        self.push_cert();
        if let Some((epoch, seq, path, extra)) = job {
            self.read_cert(epoch, seq, path, Some(text), CertFor::View, extra);
        }
    }

    /// "Look online": the shown certificate's chain again, Windows fetching missing issuers.
    fn cert_online(self: &Rc<Self>) {
        let job = {
            let mut st = self.st.borrow_mut();
            let epoch = st.epoch;
            let Some(c) = st.cert.as_mut() else { return };
            if c.online.is_some() || c.reading {
                return;
            }
            let Some(Ok(i)) = &c.read else { return };
            let index = c.shown;
            let Some(der) = i.entries.get(index).map(|e| e.der.clone()) else { return };
            let Ok(ch) = c.chainer.clone() else { return };
            c.online = Some(index);
            let path = c.path.clone();
            // Said in the status line from now on, for this file.
            st.looked_online = Some(path);
            (epoch, st.cert.as_ref().map(|c| c.seq).unwrap_or_default(), index, der, ch)
        };
        self.push_cert();
        let (epoch, seq, index, der, ch) = job;
        let send = self.send();
        std::thread::spawn(move || {
            let result = ch.chain(&der, true);
            send(Msg::CertChain { epoch, seq, index, online: true, result });
        });
    }

    /// "Match a key…": a private key file picked is compared with what is shown.
    fn cert_match_key(self: &Rc<Self>) {
        let Some(p) = (self.pick_cert)(true) else { return };
        let (epoch, seq) = {
            let mut st = self.st.borrow_mut();
            st.cert_jobs += 1;
            st.cert_side = Some(st.cert_jobs);
            (st.epoch, st.cert_jobs)
        };
        self.read_cert(epoch, seq, p, None, CertFor::Key, Vec::new());
    }

    fn cert_copy_details(self: &Rc<Self>) -> bool {
        let text = {
            let st = self.st.borrow();
            let Some(c) = &st.cert else { return false };
            if c.read.is_none() {
                return false;
            }
            cert_text(c, &cert_shown(c, now_unix(), true))
        };
        self.copy_text(&text)
    }

    fn push_cert(&self) {
        let Some(ui) = self.ui() else { return };
        let st = self.st.borrow();
        // Typed but never sent, a password lives only while its field is shown:
        // it goes when the view is left, when the field hides, and so with its file, since every
        // file opened is first "Reading…", with no field.
        let Some(c) = st.cert.as_ref().filter(|_| st.view == View::Cert) else {
            ui.set_c_password_text("".into());
            return;
        };
        let s = cert_shown(c, now_unix(), false);
        if !s.password_needed {
            ui.set_c_password_text("".into());
        }
        ui.set_status_right(status_right(&st).into());
        ui.set_c_tone(tone(s.tone));
        ui.set_c_title(s.title.as_str().into());
        ui.set_c_detail(s.detail.as_str().into());
        let name = c.path.file_name().map(|n| minisign::clean(&n.to_string_lossy(), 200)).unwrap_or_default();
        ui.set_c_name(name.as_str().into());
        ui.set_c_path(crate::host::shown(&c.path).into());
        ui.set_c_folder(c.path.parent().map(|d| minisign::clean(&crate::host::shown(d), 2000)).unwrap_or_default().into());
        ui.set_c_summary(if c.reading && c.read.is_none() { "Reading…".into() } else { s.summary.as_str().into() });
        ui.set_c_password_needed(s.password_needed);
        ui.set_c_password_status(c.password_status.1.as_str().into());
        ui.set_c_password_tone(tone(c.password_status.0));
        let lines: Vec<CertLine> = s.lines.iter().map(|(l, v, t, cp, a, _)| CertLine { label: l.as_str().into(), value: v.as_str().into(), tone: tone(*t), copy: cp.as_str().into(), a11y: a.as_str().into() }).collect();
        ui.set_c_lines(ModelRc::new(VecModel::from(lines)));
        match &s.chain {
            Some((links, status, t, online)) => {
                ui.set_c_has_chain(true);
                ui.set_c_links(ModelRc::new(VecModel::from(links.iter().map(|(x, t)| CertLink { text: x.as_str().into(), tone: tone(*t) }).collect::<Vec<_>>())));
                ui.set_c_chain_status(status.as_str().into());
                ui.set_c_chain_tone(tone(*t));
                ui.set_c_can_online(*online);
            }
            None => {
                ui.set_c_has_chain(false);
                ui.set_c_links(ModelRc::default());
                ui.set_c_can_online(false);
            }
        }
        // The key line once a certificate or request is shown (a key file alone has its own).
        let key = s.key.as_ref().filter(|_| c.has_entries());
        ui.set_c_has_key_line(key.is_some());
        ui.set_c_key_text(key.map(|k| k.0.as_str()).unwrap_or_default().into());
        ui.set_c_key_tone(key.map(|k| tone(k.1)).unwrap_or(0));
        ui.set_c_notes(s.notes.as_str().into());
        let status = match (c.reading, c.took) {
            (true, _) => format!("Reading {name}…"),
            (false, Some(t)) => format!("{name} · {} · read in {}", s.summary, time::took(t)),
            _ => name.clone(),
        };
        self.set_status(&ui, status);
    }

    // ---------- keys ----------

    fn open_keys(self: &Rc<Self>) {
        if let Some(ui) = self.ui() {
            ui.set_key_name("".into());
            ui.set_key_text("".into());
            ui.set_key_error("".into());
            ui.set_keys_open(true);
        }
        self.push_keys();
    }

    fn keys_closed(self: &Rc<Self>) {
        if let Some(ui) = self.ui() {
            ui.set_keys_open(false);
        }
    }

    fn key_add(self: &Rc<Self>) {
        let Some(ui) = self.ui() else { return };
        let name = ui.get_key_name().to_string();
        let text = ui.get_key_text().to_string();
        let parsed = minisign::Key::parse(&name, &text);
        let mut added = None;
        let err = match parsed {
            Err(e) => Some(e),
            Ok(k) if k.id == self.vibeware.id => Some("That is VibeWare's own key: it is built in".into()),
            Ok(k) if self.st.borrow().prefs.keys(&self.vibeware).iter().any(|x| x.id == k.id) => Some(format!("A key with ID {} is already here", k.id_text())),
            Ok(k) => {
                let saved = SavedKey { name: k.name.clone(), key: k.line.clone() };
                self.remember(move |p| p.add_key(&saved));
                ui.set_key_name("".into());
                ui.set_key_text("".into());
                added = Some(k.id);
                None
            }
        };
        ui.set_key_error(err.unwrap_or_default().into());
        self.push_keys();
        // The key the list view's checksum file was signed with: its signature again.
        let view_by_it = added.is_some() && self.st.borrow().list.as_ref().is_some_and(|l| matches!(&l.sig, Some(Some((Outcome::UnknownKey { .. }, id))) if *id == added));
        if view_by_it {
            self.recheck_list_sig();
        }
        // The key the open file's checksum file was signed with: the file is checked again, so
        // the card upgrades without being asked.
        let list_by_it = added.is_some() && self.st.borrow().one.as_ref().is_some_and(|o| o.list_key == added && matches!(o.facts.list_sig, Some(Outcome::UnknownKey { .. })));
        if list_by_it && self.st.borrow().view == View::One {
            self.again();
        } else {
            self.recheck_signature();
        }
    }

    fn key_remove(self: &Rc<Self>, i: usize) {
        // Row 0 is VibeWare's (never removed); the user's keys follow in their saved order.
        let keys = self.st.borrow().prefs.keys(&self.vibeware);
        let Some(k) = keys.get(i).filter(|k| !k.vibeware).cloned() else { return };
        let id = k.id;
        self.remember(move |p| p.keys.retain(|s| minisign::Key::parse(&s.name, &s.key).map(|x| x.id != id).unwrap_or(true)));
        // A signature checked with it is no longer one VibeVerify knows the key of: the file's,
        // and its checksum file's.
        {
            let mut st = self.st.borrow_mut();
            if let Some(o) = st.one.as_mut() {
                let by_it = o.sig_key == Some(k.id) && matches!(&o.facts.sig, Sig::Done(s) if by_key(s));
                if by_it {
                    o.facts.sig = Sig::Done(Outcome::UnknownKey { id: k.id_text() });
                }
                if o.list_key == Some(k.id) && o.facts.list_sig.as_ref().is_some_and(by_key) {
                    o.facts.list_sig = Some(Outcome::UnknownKey { id: k.id_text() });
                }
            }
            // The list view's checksum file too: no green left standing.
            if let Some(Some(Some((s, Some(id))))) = st.list.as_mut().map(|l| l.sig.as_mut())
                && *id == k.id
                && by_key(s)
            {
                *s = Outcome::UnknownKey { id: k.id_text() };
            }
        }
        self.push_keys();
        self.push_one();
        self.push_list(true);
    }

    fn push_keys(&self) {
        let Some(ui) = self.ui() else { return };
        let rows: Vec<KeyRow> = self
            .st
            .borrow()
            .prefs
            .keys(&self.vibeware)
            .iter()
            .map(|k| KeyRow { name: k.name.as_str().into(), id: k.id_text().into(), line: k.line.as_str().into(), builtin: k.vibeware })
            .collect();
        ui.set_keys(ModelRc::new(VecModel::from(rows)));
    }

    // ---------- SHA256SUMS ----------

    /// Write SHA256SUMS for the list; `replace`: the file the user agreed to replace (written
    /// only when it is still this list's).
    fn create_sums(self: &Rc<Self>, replace: Option<(PathBuf, u64)>) {
        let job = {
            let st = self.st.borrow();
            let epoch = st.list_epoch;
            let Some(l) = &st.list else { return };
            let Some(root) = &l.root else { return };
            if l.running {
                return;
            }
            let target = root.join("SHA256SUMS");
            if replace.as_ref().is_some_and(|(p, e)| *e != epoch || *p != target) {
                return;
            }
            let failed = l.rows.iter().filter(|r| matches!(r.state, RowState::Failed(_))).count();
            // A checksum file that leaves out files it should list is no checksum file.
            let why = if failed > 0 {
                Some(format!("{} could not be read", plural(failed, "file", "files")))
            } else if l.stopped {
                Some("the hashing was stopped before it finished".into())
            } else if !l.skipped.is_empty() {
                Some(format!("{} could not be listed (links, unreadable folders, names it cannot spell)", plural(l.skipped.len(), "item", "items")))
            } else {
                None
            };
            if let Some(why) = why {
                drop(st);
                self.toast(format!("SHA256SUMS was not written: {why}"), ToastKind::Error);
                return;
            }
            let lines: Vec<(String, String)> = l.rows.iter().filter_map(|r| Some((r.sha256.clone()?, r.rel.clone()))).collect();
            let hashed: Vec<(String, Option<Stamp>)> = l.rows.iter().map(|r| (r.rel.clone(), r.hashed_at)).collect();
            (target, root.clone(), lines, hashed, epoch)
        };
        let (target, root, lines, hashed, epoch) = job;
        let replace = replace.is_some();
        self.st.borrow_mut().writing = true;
        let send = self.send();
        std::thread::spawn(move || {
            // What was hashed is a plan, not a fact: the folder is looked at again right before
            // the list is written.
            let changed = match changed_since(&root, &hashed) {
                Ok(0) => None,
                Ok(n) => Some(format!("{} changed since the hashing (Check again first)", plural(n, "file", "files"))),
                Err(e) => Some(format!("the folder could not be looked at again: {e}")),
            };
            if let Some(why) = changed {
                send(Msg::Written { epoch, result: Err(Failed(why)) });
                return;
            }
            // Whether one is there is asked here, not on the window's thread (a share may hang).
            // Only "not there, and the folder answers" writes without the question; a look that
            // failed otherwise writes nothing.
            if !replace {
                match sums_there(&target, std::fs::metadata(&target)) {
                    Ok(false) => {}
                    Ok(true) => {
                        send(Msg::Written { epoch, result: Err(Exists(target)) });
                        return;
                    }
                    Err(why) => {
                        send(Msg::Written { epoch, result: Err(Failed(why)) });
                        return;
                    }
                }
            }
            let n = lines.len();
            let r = prefs::write_atomic(&target, sums::render(&lines).as_bytes()).map(|_| (target, n)).map_err(|e| Failed(crate::host::io_words(&e)));
            send(Msg::Written { epoch, result: r });
        });
    }

    fn ask(self: &Rc<Self>, a: Ask) {
        let Some(ui) = self.ui() else { return };
        match &a {
            Ask::Replace(p, _) => {
                ui.set_confirm_title("Replace SHA256SUMS?".into());
                ui.set_confirm_body(format!("{} is already there. Replace it with the hashes of the files listed now?", minisign::clean(&crate::host::shown(p), 2000)).into());
                ui.set_confirm_ok("Replace".into());
            }
        }
        self.st.borrow_mut().ask = Some(a);
        ui.set_confirm_open(true);
    }

    fn confirm(self: &Rc<Self>, yes: bool) {
        let a = self.st.borrow_mut().ask.take();
        if let Some(ui) = self.ui() {
            ui.set_confirm_open(false);
        }
        if let (true, Some(Ask::Replace(p, epoch))) = (yes, a) {
            self.create_sums(Some((p, epoch)));
        }
    }

    fn copy_list(self: &Rc<Self>) -> bool {
        let text = {
            let st = self.st.borrow();
            let Some(l) = &st.list else { return false };
            let lines: Vec<(String, String)> = l.rows.iter().filter_map(|r| Some((r.sha256.clone()?, r.rel.clone()))).collect();
            sums::render(&lines)
        };
        if text.is_empty() {
            self.toast("No file is hashed yet", ToastKind::Info);
            return false;
        }
        self.copy_text(&text)
    }

    // ---------- the window ----------

    fn push_all(&self) {
        let Some(ui) = self.ui() else { return };
        let (view, opening, can_back, prefs) = {
            let st = self.st.borrow();
            (st.view, st.opening, st.view == View::One && st.one.as_ref().is_some_and(|o| o.from_list) && st.list.is_some(), st.prefs.clone())
        };
        ui.set_view(match view {
            View::Empty => 0,
            View::One => 1,
            View::List => 2,
            View::Cert => 3,
        });
        ui.set_opening(opening);
        ui.set_can_back(can_back);
        ui.set_sha512(prefs.sha512);
        ui.set_sha1(prefs.sha1);
        ui.set_md5(prefs.md5);
        ui.set_status_right(status_right(&self.st.borrow()).into());
        self.push_empty();
        self.push_one();
        self.push_list(true);
        self.push_cert();
    }

    fn push_empty(&self) {
        let Some(ui) = self.ui() else { return };
        let st = self.st.borrow();
        if st.view != View::Empty {
            return;
        }
        let (t, s) = match &st.pre_read {
            Pasted::Empty => (0, String::new()),
            Pasted::Value { expected, .. } => (2, format!("{} ready: it is compared with the next file you open", expected.algo.name())),
            Pasted::Invalid(m) => (4, m.clone()),
        };
        ui.set_pre_text(st.pre.as_str().into());
        ui.set_pre_seq(st.pre_seq);
        ui.set_pre_status(s.into());
        ui.set_pre_tone(t);
        self.set_status(&ui, if st.opening { "Opening…" } else { "Drop a file, or open one with Ctrl+O" }.into());
    }

    fn push_one(&self) {
        let Some(ui) = self.ui() else { return };
        let st = self.st.borrow();
        if st.view != View::One {
            return;
        }
        let Some(o) = &st.one else { return };
        let f = &o.facts;
        let (t, title, detail) = verdict::headline(f);
        ui.set_sha512(st.prefs.sha512);
        ui.set_sha1(st.prefs.sha1);
        ui.set_md5(st.prefs.md5);
        ui.set_v_tone(tone(t));
        ui.set_v_title(title.into());
        ui.set_v_detail(detail.into());
        // Names and paths from outside are shown cleaned (an RLO would reorder them); the
        // facts, the copied path and anything written keep them as they are.
        ui.set_f_name(minisign::clean(&f.name, 200).into());
        // A file opened from a list has its verbatim path (`\\?\`): shown without it.
        ui.set_f_path(crate::host::shown(&o.path).into());
        ui.set_f_is_cert(o.path.file_name().is_some_and(cert::is_cert_name));
        ui.set_f_folder(o.path.parent().map(|d| minisign::clean(&crate::host::shown(d), 2000)).unwrap_or_default().into());
        ui.set_f_size(match &o.gathered {
            Some(g) => size_words(g.size, g.modified).into(),
            None => f.error.clone().unwrap_or_else(|| "…".into()).into(),
        });
        // Hashes.
        let mut lines = Vec::new();
        if let Some(Ok(h)) = &f.hashed {
            for (a, d) in &h.digests {
                // SHA-256 always; the others when switched on or the Expected value's.
                let shown = *a == Algo::Sha256
                    || st.prefs.algos().contains(a)
                    || f.expected.as_ref().is_some_and(|(e, _)| e.algo == *a);
                if shown {
                    lines.push(HashLine { label: a.name().into(), value: lines64(d).into(), copy: d.as_str().into(), weak: a.weak() });
                }
            }
        }
        if lines.is_empty() {
            let v = match &f.hashed {
                Some(Err(e)) => e.to_string(),
                _ => "…".into(),
            };
            lines.push(HashLine { label: "SHA-256".into(), value: v.into(), copy: "".into(), weak: false });
        }
        ui.set_hashes(ModelRc::new(VecModel::from(lines)));
        ui.set_hashing(o.passing.is_some() && o.gathered.is_some());
        let (done, total) = f.progress.unwrap_or((0, o.gathered.as_ref().map(|g| g.size).unwrap_or(0)));
        ui.set_hash_progress(if total > 0 { done as f32 / total as f32 } else { -1.0 });
        let speed = o.passing.as_ref().map(|(_, t)| time::speed(done, t.elapsed())).unwrap_or_default();
        ui.set_hash_progress_text(format!("{} of {}{}", time::size(done), time::size(total), if speed.is_empty() || done == 0 { String::new() } else { format!(" · {speed}") }).into());
        // Expected.
        ui.set_expected_text(o.typed.as_str().into());
        ui.set_expected_seq(st.expected_seq);
        let (et, es) = match &o.typed_read {
            Pasted::Invalid(m) => (Tone::Danger, m.clone()),
            _ => {
                let (t, mut s) = verdict::compare_line(f);
                if let Pasted::Value { named: Some(n), .. } = &o.typed_read
                    && !expected::base_name(n).eq_ignore_ascii_case(&f.name)
                {
                    s.push_str(&format!(" · the pasted line names {}", minisign::clean(n, 80)));
                }
                if s.is_empty() && f.hashed.is_some() && verdict::headline(f).0 != Tone::Ok {
                    s = "Nothing to compare with yet: paste the publisher's hash".into();
                }
                (t, s)
            }
        };
        ui.set_expected_status(es.into());
        ui.set_expected_tone(tone(et));
        let mut diff = Vec::new();
        if let (verdict::Compare::Mismatch { differ }, Some((e, _))) = (verdict::compare(f), &f.expected) {
            let actual = f.digest(e.algo).unwrap_or("");
            for (k, (a, x)) in actual.as_bytes().chunks(64).zip(e.hex.as_bytes().chunks(64)).enumerate() {
                let marks: Vec<usize> = differ.iter().filter(|&&d| d >= k * 64 && d < k * 64 + 64).map(|d| d - k * 64).collect();
                let first = k == 0;
                diff.push(DiffLine { label: if first { "computed" } else { "" }.into(), text: String::from_utf8_lossy(a).to_string().into(), marks: "".into() });
                diff.push(DiffLine { label: if first { "expected" } else { "" }.into(), text: String::from_utf8_lossy(x).to_string().into(), marks: expected::markers(x.len(), &marks).into() });
            }
        }
        ui.set_diff(ModelRc::new(VecModel::from(diff)));
        // Signatures and origin.
        let name = &minisign::clean(&f.name, 200);
        let looked = format!("{name}.minisig, {name}.sig");
        let (stn, sts) = if o.gathered.is_none() && f.sig == Sig::Pending { (Tone::Busy, "…".into()) } else { verdict::sig_line(f, &looked) };
        ui.set_sig_text(sts.into());
        ui.set_sig_tone(tone(stn));
        ui.set_sig_unknown_key(matches!(f.sig, Sig::Done(Outcome::UnknownKey { .. })));
        let (wt, ws) = verdict::windows_line(f);
        ui.set_win_text(ws.into());
        ui.set_win_tone(tone(wt));
        let (from, from_detail) = from_lines(o.gathered.as_ref());
        ui.set_from_text(from.into());
        ui.set_from_detail(from_detail.into());
        // Status.
        let status = if o.passing.is_some() {
            format!("Reading {name}…")
        } else if let Some((took, bytes)) = o.took {
            let algos: Vec<&str> = o.computed().iter().map(|a| a.name()).collect();
            // A speed only where it means something: a read too short to time says just its time.
            let how = if took >= Duration::from_millis(50) { format!("{} ({})", time::took(took), time::speed(bytes, took)) } else { time::took(took) };
            format!("{name} · {} read in {how} · {}", time::size(bytes), algos.join(", "))
        } else {
            name.clone()
        };
        self.set_status(&ui, status);
    }

    /// The status line, starting with "Portable" for a portable copy.
    fn set_status(&self, ui: &AppWindow, text: String) {
        ui.set_status_left(if self.mode.portable() && !text.is_empty() { format!("Portable · {text}") } else { text }.into());
    }

    fn push_list(&self, rebuild: bool) {
        let Some(ui) = self.ui() else { return };
        let st = self.st.borrow();
        if st.view != View::List {
            return;
        }
        let Some(l) = &st.list else {
            ui.set_list_title("Listing the files…".into());
            ui.set_s_files("—".into());
            ui.set_s_verified("—".into());
            ui.set_s_verified_caption("MATCHED".into());
            ui.set_s_verified_tone(0);
            ui.set_list_note("".into());
            ui.set_s_mismatch("—".into());
            ui.set_s_missing("—".into());
            ui.set_list_busy(true);
            ui.set_can_create(false);
            ui.set_list_progress(-1.0);
            self.set_status(&ui, "Listing the files…".into());
            return;
        };
        // Green only for what is verified; otherwise MATCHED, neutral, and the line says why.
        let proof = l.proof();
        let verified = matches!(proof, Some((Tone::Ok, _)));
        if rebuild {
            let rows: Vec<ListRow> = l.rows.iter().map(|r| row_ui(r, l.hash_algo, verified)).collect();
            self.rows_model.set_vec(rows);
        }
        ui.set_s_verified_caption(if verified { "VERIFIED" } else { "MATCHED" }.into());
        ui.set_s_verified_tone(match &proof {
            Some((t @ (Tone::Ok | Tone::Danger), _)) => tone(*t),
            _ => 0,
        });
        let (note, note_tone) = match proof {
            Some((t, words)) => {
                let mut c = words.chars();
                (c.next().map(|f| f.to_uppercase().chain(c).collect::<String>() + ".").unwrap_or_default(), tone(t))
            }
            None => (String::new(), 0),
        };
        ui.set_list_note(note.into());
        ui.set_list_note_tone(note_tone);
        let count = |f: &dyn Fn(&RowState) -> bool| l.rows.iter().filter(|r| f(&r.state)).count();
        let listed = l.rows.iter().filter(|r| r.state != RowState::NotListed).count();
        let checking = l.sums.is_some();
        let n = |v: usize| if checking { time::group(v as u64) } else { "—".into() };
        ui.set_list_title(l.title.as_str().into());
        ui.set_hash_head(l.hash_algo.name().into());
        ui.set_s_files(time::group(listed as u64).into());
        ui.set_s_verified(n(count(&|s| *s == RowState::Match)).into());
        ui.set_s_mismatch(n(count(&|s| *s == RowState::Mismatch)).into());
        ui.set_s_missing(n(count(&|s| *s == RowState::Missing)).into());
        ui.set_list_busy(l.running);
        ui.set_can_create(l.root.is_some() && l.sums.is_none());
        ui.set_list_progress(if l.running && l.bytes_total > 0 { (l.bytes_done as f32 / l.bytes_total as f32).min(1.0) } else if l.running { -1.0 } else { -2.0 });
        let failed = count(&|s| matches!(s, RowState::Failed(_)));
        let extra = count(&|s| *s == RowState::NotListed);
        let refused = count(&|s| matches!(s, RowState::Refused(_)));
        let hashed = count(&|s| matches!(s, RowState::Hashed | RowState::Match | RowState::Mismatch));
        let todo = l.rows.iter().filter(|r| r.hashable()).count();
        let mut parts = vec![if l.running { format!("Hashing {} of {}", time::group((hashed + 1).min(todo) as u64), plural(todo, "file", "files")) } else if l.stopped { format!("Stopped after {} of {}", time::group(hashed as u64), plural(todo, "file", "files")) } else { format!("{} hashed", plural(hashed, "file", "files")) }];
        if extra > 0 {
            parts.push(format!("{} not listed", plural(extra, "file", "files")));
        }
        if refused > 0 {
            parts.push(format!("{} refused", plural(refused, "line", "lines")));
        }
        if failed > 0 {
            parts.push(format!("{} unreadable", plural(failed, "file", "files")));
        }
        if !l.skipped.is_empty() {
            parts.push(format!("{} skipped", plural(l.skipped.len(), "item", "items")));
        }
        // Said for as long as the list is shown, not only by a toast.
        if l.damaged > 0 {
            let sname = l.sums.as_ref().and_then(|s| s.file_name()).map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            parts.push(minisign::clean(&format!("{} of {sname} could not be read", plural(l.damaged, "line", "lines")), 200));
        }
        if let (Some(t), false) = (l.took, l.running) {
            // A speed for big reads only: for many small files the time is opening them, not reading.
            parts.push(if t >= Duration::from_millis(50) && l.bytes_read >= 64 << 20 { format!("{} in {} ({})", time::size(l.bytes_read), time::took(t), time::speed(l.bytes_read, t)) } else { format!("{} in {}", time::size(l.bytes_read), time::took(t)) });
        }
        self.set_status(&ui, parts.join(" · "));
    }

    // ---------- About's install check ----------

    /// "Check this install": one at a time, on a worker (it reads the files and may go online);
    /// the window looks for the answer every CHECK_POLL_MS meanwhile and goes on. Closing About
    /// leaves it running: the answer lands in the rows, which About shows when it opens again.
    fn check_install(self: &Rc<Self>) {
        let Some(ui) = self.ui() else { return };
        let seq = {
            let mut st = self.st.borrow_mut();
            if st.check_rx.is_some() {
                return;
            }
            st.check_seq += 1;
            st.check_seq
        };
        let (tx, rx) = channel();
        self.st.borrow_mut().check_rx = Some(rx);
        ui.set_checking(true);
        let (inspect, fetch, release) = (self.inspect.clone(), self.fetch.clone(), self.release.clone());
        // Installed: the uninstaller and the command line are checked too; portable: the exe alone.
        let installed = !self.mode.portable();
        std::thread::spawn(move || {
            let local = inspect(&installed);
            // The exe updated or replaced under this one while it ran: nothing to compare.
            let rows = if local.replaced {
                crate::check::replaced_rows(&release, &local)
            } else {
                let fetched = fetch_within(fetch, crate::check::list_path(release.app), release.wait);
                crate::check::rows(&release, &local, fetched)
            };
            let _ = tx.send((seq, rows));
        });
        let w = Rc::downgrade(self);
        self.check_timer.start(TimerMode::Repeated, Duration::from_millis(CHECK_POLL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.poll_check();
            }
        });
    }

    /// The check's answer, once it is there: the rows, and the button back.
    fn poll_check(&self) {
        let got = {
            let st = self.st.borrow();
            let Some(rx) = st.check_rx.as_ref() else { return };
            match rx.try_recv() {
                Ok((seq, rows)) => Some((seq == st.check_seq).then_some(rows)),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Some(Rows::stopped())),
            }
        };
        let Some(rows) = got else { return };
        self.check_timer.stop();
        self.st.borrow_mut().check_rx = None;
        if let Some(rows) = rows {
            self.show_rows(&rows);
        }
        if let Some(ui) = self.ui() {
            ui.set_checking(false);
            ui.set_checked(true);
        }
    }

    fn show_rows(&self, rows: &Rows) {
        let dot = |d: Dot| match d {
            Dot::Idle => CheckDot::Idle,
            Dot::Ok => CheckDot::Ok,
            Dot::Warn => CheckDot::Warn,
            Dot::Danger => CheckDot::Danger,
        };
        let all: Vec<CheckRow> = rows.all().iter().map(|(name, r)| CheckRow { name: SharedString::from(*name), text: SharedString::from(r.text.as_str()), dot: dot(r.dot) }).collect();
        self.check_rows.set_vec(all);
    }

    // ---------- toasts, prefs, clipboard ----------

    fn push_toasts(&self) {
        let items: Vec<ToastItem> = self.st.borrow().toasts.iter().map(|(id, text, kind)| ToastItem { id: *id, text: text.as_str().into(), kind: *kind, action: "".into() }).collect();
        crate::sync_toasts(&self.toast_rows, items);
    }

    pub fn toast(self: &Rc<Self>, text: impl Into<String>, kind: ToastKind) {
        let id = {
            let mut st = self.st.borrow_mut();
            st.toast_seq += 1;
            let id = st.toast_seq;
            let text: String = text.into();
            st.toasts.push((id, minisign::clean(&text, 2000), kind));
            let n = st.toasts.len();
            if n > 4 {
                let gone: Vec<i32> = st.toasts.drain(..n - 4).map(|t| t.0).collect();
                for g in gone {
                    st.toast_time.remove(&g);
                }
            }
            id
        };
        self.push_toasts();
        self.arm_toast(id, if kind == ToastKind::Error { 10_000 } else { 4_000 });
    }

    fn arm_toast(self: &Rc<Self>, id: i32, ms: u64) {
        let seq = {
            let mut st = self.st.borrow_mut();
            let t = st.toast_time.entry(id).or_insert((0, ms));
            t.0 += 1;
            t.0
        };
        let me = Rc::downgrade(self);
        Timer::single_shot(Duration::from_millis(ms), move || {
            let Some(a) = me.upgrade() else { return };
            let current = a.st.borrow().toast_time.get(&id).is_some_and(|t| t.0 == seq);
            // Behind a dialog (dimmed by its scrim): it waits (`dialogs_closed` gives it its
            // time again).
            if current && !a.ui().is_some_and(|ui| ui.get_dialog_open()) {
                a.dismiss_toast(id);
            }
        });
    }

    fn dialogs_closed(self: &Rc<Self>) {
        let all: Vec<(i32, u64)> = self.st.borrow().toast_time.iter().map(|(id, t)| (*id, t.1)).collect();
        for (id, ms) in all {
            self.arm_toast(id, ms);
        }
    }

    fn dismiss_toast(&self, id: i32) {
        {
            let mut st = self.st.borrow_mut();
            st.toasts.retain(|t| t.0 != id);
            st.toast_time.remove(&id);
        }
        self.push_toasts();
    }

    fn copy_text(self: &Rc<Self>, t: &str) -> bool {
        let ok = (self.copy)(t);
        if !ok {
            self.toast("Could not copy: the clipboard is busy", ToastKind::Error);
        }
        ok
    }

    fn toggle_theme(&self) {
        let Some(ui) = self.ui() else { return };
        let theme = ui.global::<crate::Theme>();
        let dark = !theme.get_dark();
        theme.set_dark(dark);
        self.remember(move |p| p.theme = Some(if dark { "dark" } else { "light" }.into()));
    }

    /// A change to the prefs: at once in this window, and saved onto the newest ones on disk
    /// (another VibeVerify's too) by the prefs thread. Numbered and queued here, on the window's
    /// thread, one right after the other: the store's count (`Store::sight_counted`) is this
    /// number, so the window puts on again exactly the changes the file it is handed lacks.
    fn remember(&self, f: impl Fn(&mut Prefs) + Send + Sync + 'static) {
        let f: PrefsChange = Arc::new(f);
        {
            let mut st = self.st.borrow_mut();
            f(&mut st.prefs);
            st.prefs_sent += 1;
            let n = st.prefs_sent;
            if let Some(v) = st.prefs_unread.as_mut() {
                v.push((n, f.clone()));
            }
        }
        // Queued on the store (no disk here) before its wake; the prefs thread writes a burst once.
        self.store.queue(f);
        self.prefs_pending.fetch_add(1, Ordering::SeqCst);
        if self.prefs_tx.send(()).is_err() {
            self.prefs_pending.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// At exit (and in tests): the prefs writer's last changes onto the file, two seconds at most
    /// for each wait; when one gives up nothing more is written (`finish_prefs_of`).
    pub fn finish_prefs(&self) {
        finish_prefs_of(&self.store, &self.prefs_pending, PREFS_FINISH);
    }

    /// The real exit (`main`, once, right after `finish_prefs`): the store stopped, so nothing is
    /// written after it, the writer's own once-a-second retry included, whatever the last save's own
    /// lock wait did. `finish_prefs` alone (the tests call it twice) never stops.
    pub fn stop_prefs(&self) {
        self.store.stop();
    }

    // ---------- for the tests ----------

    /// The list's rows as (name, status, hash).
    pub fn list_rows(&self) -> Vec<(String, String, String)> {
        (0..self.rows_model.row_count()).filter_map(|i| self.rows_model.row_data(i)).map(|r| (r.name.to_string(), r.status.to_string(), r.hash.to_string())).collect()
    }

    /// The one file's digest in `a`, when computed.
    pub fn digest(&self, a: Algo) -> Option<String> {
        self.st.borrow().one.as_ref().and_then(|o| o.facts.digest(a).map(String::from))
    }
}

/// How many of the hashed files (relative path, size, time and file hashed) the folder no
/// longer holds as they were: changed, gone, another file under the name, or new beside them.
/// Each is opened again by its path, never judged by its directory entry (which stays stale
/// for a file written through a hard link elsewhere); a file whose id Windows cannot give
/// counts as changed. Blocking: on the writing thread.
fn changed_since(root: &Path, hashed: &[(String, Option<Stamp>)]) -> Result<usize, String> {
    let now = sums::list(root, &sums::own_files("SHA256SUMS"), &AtomicBool::new(false))?;
    if !now.skipped.is_empty() {
        return Err(format!("{} could not be listed", plural(now.skipped.len(), "item", "items")));
    }
    let mut was: std::collections::HashMap<&str, Option<Stamp>> = hashed.iter().map(|(r, at)| (r.as_str(), *at)).collect();
    let mut changed = 0;
    for f in &now.files {
        let same = match was.remove(f.rel.as_str()) {
            Some(Some(at)) => at.2.is_some() && crate::host::file_id_of(&f.path).ok().and_then(|(file, id)| Some((file.metadata().ok()?, id))).is_some_and(|(m, id)| at == (m.len(), m.modified().ok(), id)),
            _ => false,
        };
        if !same {
            changed += 1;
        }
    }
    Ok(changed + was.len())
}

/// Whether SHA256SUMS is there, from the writing thread's look at it: `Ok(false)` only when it
/// is not there and its folder answers; a look that failed otherwise is no answer, and nothing
/// is written over a list nobody could look at.
fn sums_there(target: &Path, look: std::io::Result<std::fs::Metadata>) -> Result<bool, String> {
    match look {
        Ok(_) => Ok(true),
        Err(e) if crate::host::gone(&e, target) => Ok(false),
        Err(e) => Err(format!("SHA256SUMS in it could not be looked at: {}", crate::host::io_words(&e))),
    }
}

/// The list's hashing has ended; `stopped`: Stop was pressed. A Stop that came after the last
/// file was hashed stopped nothing: the list is finished, not "stopped".
fn finish_list(l: &mut List, stopped: bool) {
    l.running = false;
    l.took = Some(l.started.elapsed());
    l.stopped = stopped && l.rows.iter().any(|r| matches!(r.state, RowState::Queued | RowState::Hashing(_)));
    if l.stopped {
        for r in &mut l.rows {
            if matches!(r.state, RowState::Queued | RowState::Hashing(_)) {
                r.state = RowState::Stopped;
            }
        }
    }
}

/// A row as the table shows it; a match is green only when the list is `verified`.
fn row_ui(r: &Row, head: Algo, verified: bool) -> ListRow {
    let (status, t, note) = match &r.state {
        RowState::Queued => ("queued".to_string(), 0, String::new()),
        RowState::Hashing(p) => (format!("hashing {p} %"), 1, String::new()),
        RowState::Hashed => ("hashed".into(), 0, String::new()),
        RowState::Match => ("match".into(), if verified { 2 } else { 0 }, String::new()),
        RowState::Mismatch => ("mismatch".into(), 4, r.expected.as_ref().map(|e| format!("expected {} {}", e.algo.name(), e.hex)).unwrap_or_default()),
        RowState::Missing => ("missing".into(), 4, "listed in the checksum file, not in the folder".into()),
        RowState::NotListed => ("not listed".into(), 3, "in the folder, not in the checksum file".into()),
        RowState::Refused(why) => ("refused".into(), 4, format!("the checksum file names {why}")),
        RowState::Failed(e) => ("unreadable".into(), 4, e.clone()),
        RowState::Stopped => ("not hashed".into(), 0, "the hashing was stopped first".into()),
    };
    let hash = if head == Algo::Sha256 { r.sha256.as_deref() } else { r.other.as_deref().or(r.sha256.as_deref()) };
    ListRow {
        // Shown cleaned; `rel` itself stays raw (Create writes it into SHA256SUMS).
        name: minisign::clean(&r.rel, 300).into(),
        size: r.size.map(time::size).unwrap_or_default().into(),
        hash: hash.unwrap_or_default().into(),
        status: status.into(),
        tone: t,
        note: note.into(),
    }
}

/// The rows of a list (on a worker): a folder (checked against its checksum file, if any), or
/// files and folders dropped together. The second value is a note for a toast.
fn plan_list(root: Option<PathBuf>, sums: Option<(PathBuf, expected::Sums)>, paths: Vec<PathBuf>, cancel: &AtomicBool) -> Result<(List, String), String> {
    let row = |rel: String, path: Option<PathBuf>, size: Option<u64>, expected: Option<Expected>, state: RowState| Row { rel, path, size, expected, state, sha256: None, other: None, hashed_at: None };
    let mut rows = Vec::new();
    let mut skipped = Vec::new();
    let mut note = String::new();
    let mut hash_algo = Algo::Sha256;
    let mut damaged = 0;
    let title = match (&root, &sums) {
        (Some(root), Some((sp, s))) => {
            let sname = sp.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            let mut leave = sums::own_files(&sname);
            leave.extend(sums::own_files("SHA256SUMS"));
            let listing = sums::list_for(root, &leave, s, cancel)?;
            skipped = listing.skipped.clone();
            // The checksum file's own algorithm heads the hash column when all its lines agree.
            if let Some(first) = s.entries.first()
                && s.entries.iter().all(|e| e.algo == first.algo)
            {
                hash_algo = first.algo;
            }
            for p in sums::plan(s, &listing) {
                rows.push(match p {
                    Planned::Check { rel, path, size, expected } => row(rel, Some(path), Some(size), Some(expected), RowState::Queued),
                    Planned::Missing { rel, expected } => row(rel, None, None, Some(expected), RowState::Missing),
                    Planned::Unseen { rel, why } => row(rel, None, None, None, RowState::Refused(format!("a file in a folder that was left out: {why}"))),
                    Planned::Refused { rel, why } => row(rel, None, None, None, RowState::Refused(why)),
                    Planned::Extra { rel, path, size } => row(rel, Some(path), Some(size), None, RowState::NotListed),
                });
            }
            damaged = s.skipped_count;
            if s.skipped_count > 0 {
                note = format!("{} of {} could not be read and {}", plural(s.skipped_count, "line", "lines"), sname, if s.skipped_count == 1 { "was left out" } else { "were left out" });
            }
            minisign::clean(&format!("Checked against {} in {}", sname, crate::host::shown(root)), 2000)
        }
        (Some(root), None) => {
            let listing = sums::list(root, &sums::own_files("SHA256SUMS"), cancel)?;
            skipped = listing.skipped.clone();
            for f in listing.files {
                rows.push(row(f.rel, Some(f.path), Some(f.size), None, RowState::Queued));
            }
            minisign::clean(&format!("Every file in {}", crate::host::shown(root)), 2000)
        }
        _ => {
            for p in &paths {
                let m = std::fs::metadata(p).map_err(|e| format!("{}: {}", crate::host::shown(p), crate::host::io_words(&e)))?;
                let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| p.display().to_string());
                if m.is_dir() {
                    let listing = sums::list(p, &[], cancel)?;
                    skipped.extend(listing.skipped.into_iter().map(|(r, w)| (format!("{name}/{r}"), w)));
                    for f in listing.files {
                        rows.push(row(format!("{name}/{}", f.rel), Some(f.path), Some(f.size), None, RowState::Queued));
                    }
                } else {
                    rows.push(row(name, Some(p.clone()), Some(m.len()), None, RowState::Queued));
                }
            }
            let common = paths.first().and_then(|p| p.parent()).filter(|d| paths.iter().all(|p| p.parent() == Some(d)));
            match common {
                Some(d) => minisign::clean(&format!("{} from {}", plural(paths.len(), "item", "items"), crate::host::shown(d)), 2000),
                None => format!("{} dropped", plural(paths.len(), "item", "items")),
            }
        }
    };
    if rows.len() > sums::MAX_FILES {
        return Err(format!("More than {} files: pick a smaller folder", sums::MAX_FILES));
    }
    let bytes_total = rows.iter().filter(|r| r.hashable()).filter_map(|r| r.size).sum();
    let (sums, lines) = match sums {
        Some((p, s)) => (Some(p), Some(Arc::new(s))),
        None => (None, None),
    };
    let list = List {
        title,
        root: if sums.is_none() { root.clone() } else { None },
        sums,
        rows,
        skipped,
        damaged,
        running: false,
        stopped: false,
        bytes_total,
        bytes_done: 0,
        bytes_read: 0,
        started: Instant::now(),
        took: None,
        cancel: Arc::new(AtomicBool::new(false)),
        hash_algo,
        lines,
        sig: None,
        sig_checking: false,
    };
    Ok((list, note))
}

/// Where the file came from, as the window says it: its download mark (Mark of the Web), the two
/// lines. None: not looked at yet.
fn from_lines(g: Option<&Gathered>) -> (String, String) {
    let Some(g) = g else { return ("…".into(), String::new()) };
    match &g.mark {
        // There may be one: unknown, never "no download mark".
        Err(why) => (format!("The download mark could not be read: {why}"), String::new()),
        Ok(Some(m)) => {
            let zone = m.zone_name().map(|z| format!("{z} zone")).unwrap_or_else(|| "zone not recorded".into());
            match (&m.host_url, &m.referrer_url) {
                (Some(h), r) => (
                    h.clone(),
                    match r {
                        Some(r) => format!("{zone} · from the page {r}"),
                        None => zone,
                    },
                ),
                (None, Some(r)) => (r.clone(), format!("{zone} · the page it was downloaded from")),
                (None, None) => (format!("Marked as downloaded ({zone}); the address was not recorded"), String::new()),
            }
        }
        // A FAT or exFAT stick, or a share without streams, cannot keep a mark at all: no mark
        // there says nothing about where the file came from.
        Ok(None) if g.marks_lost => ("This drive cannot keep download marks, so where the file came from is not known".into(), String::new()),
        Ok(None) => ("No download mark (it was not downloaded by a browser, or the mark was removed)".into(), String::new()),
    }
}
