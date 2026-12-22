//! The command line. `VibeVerify.exe <file> [expected-hash]` opens the window on the file (with
//! the value to compare with); `--check` runs the same checks without a window, prints what it
//! found to the console it was started from and exits 0 (verified), 1 (a check failed: a
//! mismatch, a bad signature), 2 (nothing to check against, or an error) or 3 (intact, not
//! verified: the only match is with an unsigned checksum file, or by MD5 or SHA-1), for scripts.

use crate::expected::{self, Expected, Pasted};
use crate::hash::Algo;
use crate::inspect::{self, SigFile};
use crate::minisign::{Key, Outcome};
use crate::sums::{self, Planned};
use crate::verdict::{self, Facts, Sig, Source, Tone};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Args {
    pub check: bool,
    pub help: bool,
    pub paths: Vec<PathBuf>,
    pub expected: Option<Expected>,
    pub error: Option<String>,
}

pub const USAGE: &str = "VibeVerify: is this file the one you meant to get?

  VibeVerify.exe <file> [expected-hash]     open the window on the file
  VibeVerify.exe <file|folder|SHA256SUMS>... open them (several: a list)
  VibeVerify.exe --check <file> [expected-hash]
  VibeVerify.exe --check <folder|SHA256SUMS>

--check: no window. Prints what it found and exits with
  0  verified: a SHA-256 or SHA-512 you gave matches, or one in a checksum file whose own
     signature (<list>.minisig) checks out, or a VibeWare signature or one with a key you
     added checks out
  1  a check failed: a mismatch, a bad signature (on the file or its checksum file), a missing
     file, a line of a checksum file that cannot be read
  2  nothing to check against, or the file cannot be read
  3  intact, not verified: the only match is with a checksum file that has no signature that
     checks out (it came from the same place as the download, so it shows the file arrived
     whole, not who made it), or by MD5 or SHA-1 (both can be forged)
1 and 2 win over 3. Windows starts VibeVerify without waiting for it: in a script use
`start /wait` (cmd) or `Start-Process -Wait` or a pipe (PowerShell) to get the exit code.
";

/// What one argument is: the one grammar that `parse` reads and `refused` checks first.
enum Word<'a> {
    Check,
    Help,
    /// `--` and a name that is not one of the above, told on the encoded units as VibeRename and
    /// VibeSpace do: one that is not Unicode is refused too (RH3-I1).
    Unknown(std::borrow::Cow<'a, str>),
    /// A path or the expected hash (any units: a name that is not Unicode and does not start
    /// with `--` is still a path).
    Positional,
}

fn word(x: &OsString) -> Word<'_> {
    match x.to_str() {
        Some("--check") => Word::Check,
        Some("--help" | "-h" | "/?") => Word::Help,
        _ if x.as_encoded_bytes().starts_with(b"--") => Word::Unknown(x.to_string_lossy()),
        _ => Word::Positional,
    }
}

/// The family rule: an option the app does not take ends the process with exit code 2, before
/// any window or file (main, right after the DLL block). Some(why) for the first such option,
/// the same words `parse` gives it.
pub fn refused(args: &[OsString]) -> Option<String> {
    args.iter().find_map(|x| match word(x) {
        Word::Unknown(s) => Some(format!("Unknown option {s}")),
        _ => None,
    })
}

/// Read the arguments. The last of two or more is the expected hash when it reads as one and
/// is not a path that exists.
pub fn parse(args: &[OsString]) -> Args {
    let mut a = Args { error: refused(args), ..Args::default() };
    let mut positional: Vec<OsString> = Vec::new();
    for x in args {
        match word(x) {
            Word::Check => a.check = true,
            Word::Help => a.help = true,
            Word::Unknown(_) => {}
            Word::Positional => positional.push(x.clone()),
        }
    }
    if positional.len() >= 2 {
        let last = positional.last().unwrap();
        if !Path::new(last).exists() {
            // A path that is not there is still a path (it says so later), not a hash. A '/' is
            // let through for an SRI value ("sha256-" then base64, which uses '/').
            let sri = |s: &str| ["sha256-", "sha512-"].iter().any(|p| s.get(..p.len()).is_some_and(|h| h.eq_ignore_ascii_case(p)));
            if let Some(s) = last.to_str().filter(|s| !s.contains(['\\', '.']) && (!s.contains('/') || sri(s))) {
                match expected::parse_pasted(s, None) {
                    Pasted::Value { expected, .. } => {
                        a.expected = Some(expected);
                        positional.pop();
                    }
                    Pasted::Invalid(why) if positional.len() == 2 => a.error = Some(format!("{s}: {why}")),
                    _ => {}
                }
            }
        }
    }
    a.paths = positional.into_iter().map(PathBuf::from).collect();
    a
}

/// `--check`: the exit code and what to print.
pub fn run(args: &Args, keys: &[Key]) -> (i32, String) {
    if args.help {
        return (0, USAGE.into());
    }
    if let Some(e) = &args.error {
        return (2, format!("{e}\n\n{USAGE}"));
    }
    if args.paths.is_empty() {
        return (2, USAGE.into());
    }
    let mut out = String::new();
    let mut code = 0;
    for p in &args.paths {
        let (c, text) = check_path(p, args.expected.clone(), keys);
        // Names and paths from outside (a list's lines, file names) are printed cleaned, line by
        // line: an RLO or a zero-width space would disguise what a name says.
        for l in text.lines() {
            out.push_str(&crate::minisign::clean(l, usize::MAX));
            out.push('\n');
        }
        out.push('\n');
        // A failure outranks "nothing to check against", which outranks "intact, not
        // verified", which outranks verified.
        code = match (code, c) {
            (1, _) | (_, 1) => 1,
            (2, _) | (_, 2) => 2,
            (3, _) | (_, 3) => 3,
            _ => 0,
        };
    }
    (code, out)
}

fn check_path(p: &Path, expected: Option<Expected>, keys: &[Key]) -> (i32, String) {
    // Read by its exact name (`end.` is not `end`), shown without `\\?\`.
    let p = &crate::host::exact(p);
    match std::fs::metadata(p) {
        Err(e) => (2, format!("{}\n  error     {}\n", crate::host::shown(p), crate::host::io_words(&e))),
        Ok(m) if m.is_dir() => check_folder(p, keys),
        Ok(_) => {
            let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            if expected.is_none()
                && sums::sums_kind(&name).is_some()
                && let Ok(s) = sums::read_sums(p, sums::sums_kind(&name).flatten())
            {
                // The file it is for, or every file it lists (as the window does).
                if let Some((c, e)) = sums::companion(p, &s) {
                    return check_file(&c, Some((Expected { algo: e.algo, hex: e.hex }, Source::File(p.clone()))), keys);
                }
                if s.entries.iter().any(|e| !e.name.is_empty()) {
                    return check_list(p.parent().unwrap_or(Path::new(".")), p, &s, keys);
                }
            }
            check_file(p, expected.map(|e| (e, Source::Argument)), keys)
        }
    }
}

/// One file's checks as facts: what `check_file` prints, and what the command line companion
/// (companion.rs) reports as JSON, so the two can never judge one file differently.
#[derive(Clone, Debug)]
pub struct FileFacts {
    /// What was learnt before the bytes were read (size, the checksum file and signature beside
    /// it, the download mark).
    pub gathered: inspect::Gathered,
    pub facts: Facts,
    /// `--check`'s number: 0 verified, 1 a check failed, 2 nothing to check against or the file
    /// could not be read, 3 intact, not verified.
    pub code: i32,
}

/// Every check the window makes on one file, as facts. `expected`: a value to compare with (and
/// where it came from); none: the checksum file beside it, if any. `extra`: algorithms hashed
/// beside SHA-256 and the expected value's (the command line's `--algo`; `--check` asks none).
/// `cancel` stops the hashing between blocks (the command line's `stop`; Windows' own check of
/// the code signature takes no such flag and runs to its end). `Err`: the file could not even be
/// looked at.
pub fn file_facts(p: &Path, expected: Option<(Expected, Source)>, keys: &[Key], extra: &[Algo], cancel: &AtomicBool) -> Result<FileFacts, String> {
    file_facts_by(&ByName, p, expected, keys, extra, cancel)
}

/// How the checks reach the files they read. `--check` reaches them by name (`ByName`: the
/// engine's own functions, as the window reads them); the command line companion reaches every
/// one through its guard (folders walked step by step, nothing followed, files read through the
/// folder's handle). What is judged from what is read is the same either way.
pub trait Reach: Sync {
    /// What is known before the bytes are read (`inspect::gather`).
    fn gather(&self, p: &Path) -> Result<inspect::Gathered, String>;
    /// Whether the folder `dir` is case-sensitive (`host::case_sensitive`).
    fn case_sensitive(&self, dir: &Path) -> bool;
    /// The checksum file's own signature (`sums::list_signature`).
    fn list_signature(&self, list: &Path, keys: &[Key], still_gives: &dyn Fn(&expected::Sums) -> bool) -> Option<Outcome>;
    /// Windows' code signature, and the revision of the file it is for (`authenticode::check`).
    fn windows(&self, p: &Path) -> (crate::authenticode::Verdict, Option<crate::hash::FileStamp>);
    /// One pass over the bytes: hashes, and a signature checked on the way (`inspect::pass`).
    fn pass(&self, p: &Path, exact_name: Option<&str>, algos: &[Algo], sig: Option<&str>, keys: &[Key], cancel: &AtomicBool) -> inspect::Pass;
    /// The files under `dir` (`sums::list`; `listed`: also into online-only folders that list
    /// names files in, `sums::list_for`).
    fn list(&self, dir: &Path, leave: &[String], listed: Option<&expected::Sums>, cancel: &AtomicBool) -> Result<sums::Listing, String>;
    /// One listed file hashed with `algo` (`hash::hash_file`); `Err`: it is not opened at all
    /// (refused, with a word saying why; or not checked: a limit of the run was reached).
    fn hash(&self, path: &Path, algo: Algo, cancel: &AtomicBool) -> Result<Result<crate::hash::Hashed, crate::hash::HashError>, Unhashed>;
}

/// Why a listed file was not hashed at all (`Reach::hash`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unhashed {
    /// It is not opened: a word saying why (the command line's guard).
    Refused(String),
    /// A limit of the run was reached first (the command line's row cap): not looked at.
    NotChecked,
}

/// The files reached by name, as the window reads them (`--check`).
pub struct ByName;

impl Reach for ByName {
    fn gather(&self, p: &Path) -> Result<inspect::Gathered, String> {
        inspect::gather(p)
    }
    fn case_sensitive(&self, dir: &Path) -> bool {
        crate::host::case_sensitive(dir)
    }
    fn list_signature(&self, list: &Path, keys: &[Key], still_gives: &dyn Fn(&expected::Sums) -> bool) -> Option<Outcome> {
        sums::list_signature(list, keys, still_gives).map(|(o, _)| o)
    }
    fn windows(&self, p: &Path) -> (crate::authenticode::Verdict, Option<crate::hash::FileStamp>) {
        crate::authenticode::check(p)
    }
    fn pass(&self, p: &Path, exact_name: Option<&str>, algos: &[Algo], sig: Option<&str>, keys: &[Key], cancel: &AtomicBool) -> inspect::Pass {
        inspect::pass(p, exact_name, algos, sig, keys, cancel, &mut |_, _| {})
    }
    fn list(&self, dir: &Path, leave: &[String], listed: Option<&expected::Sums>, cancel: &AtomicBool) -> Result<sums::Listing, String> {
        match listed {
            Some(s) => sums::list_for(dir, leave, s, cancel),
            None => sums::list(dir, leave, cancel),
        }
    }
    fn hash(&self, path: &Path, algo: Algo, cancel: &AtomicBool) -> Result<Result<crate::hash::Hashed, crate::hash::HashError>, Unhashed> {
        Ok(crate::hash::hash_file(path, &[algo], None, cancel, &mut |_, _| {}))
    }
}

/// `file_facts`, the files reached by `reach`.
pub fn file_facts_by(reach: &dyn Reach, p: &Path, expected: Option<(Expected, Source)>, keys: &[Key], extra: &[Algo], cancel: &AtomicBool) -> Result<FileFacts, String> {
    let g = reach.gather(p)?;
    let mut facts = Facts::new(&g.name);
    facts.expected = match (&expected, &g.sidecar) {
        (Some(e), _) => Some(e.clone()),
        (None, Some(f)) => Some((Expected { algo: f.entry.algo, hex: f.entry.hex.clone() }, Source::File(f.path.clone()))),
        _ => None,
    };
    // The checksum file's own signature, over bytes that still give this file the value compared.
    if let Some((e, Source::File(list))) = &facts.expected {
        let exact = p.parent().is_some_and(|d| reach.case_sensitive(d));
        facts.list_sig = reach.list_signature(list, keys, &|s| sums::gives_in(p, list, s, e, exact));
    }
    facts.expected_unread = g.sidecar_unread.clone();
    let mut algos = vec![Algo::Sha256];
    if let Some((e, _)) = &facts.expected {
        algos.push(e.algo);
    }
    // The checksum file's other lines for this file are checked too.
    let others: Vec<crate::expected::Entry> = match (&expected, &g.sidecar) {
        (None, Some(f)) => f.others.clone(),
        _ => Vec::new(),
    };
    algos.extend(others.iter().map(|o| o.algo));
    algos.extend_from_slice(extra);
    let sig = match &g.signature {
        SigFile::Read { text, .. } => Some(text.clone()),
        _ => None,
    };
    let windows = std::thread::scope(|s| {
        let w = s.spawn(|| reach.windows(p));
        let pass = reach.pass(p, g.exact_name.as_deref(), &algos, sig.as_deref(), keys, cancel);
        facts.sig = match (&g.signature, pass.signature) {
            (SigFile::None, _) => Sig::None,
            (SigFile::Unreadable { why, .. }, _) => Sig::Unreadable(why.clone()),
            (SigFile::Pgp { .. }, _) => Sig::Pgp,
            (SigFile::Read { .. }, Some(o)) => Sig::Done(o),
            (SigFile::Read { .. }, None) => Sig::Unreadable("not checked: the file could not be read".into()),
        };
        facts.hashed = Some(pass.hashed);
        w.join().unwrap_or((crate::authenticode::Verdict::Error("the check stopped".into()), None))
    });
    facts.set_windows(windows);
    if let (Some(x), Some((_, src))) = (verdict::contradicting(&facts, &others), facts.expected.clone()) {
        facts.expected = Some((x, src));
    }
    let (t, _, _) = verdict::headline(&facts);
    // A file that could not be read (or changed while read) was not checked: 2, not 1. A match
    // that only shows the file arrived whole (the headline says "Intact"): 3.
    let code = match t {
        _ if matches!(facts.hashed, Some(Err(_))) => 2,
        Tone::Neutral if verdict::intact_only(&facts) => 3,
        t => exit_code(t),
    };
    Ok(FileFacts { gathered: g, facts, code })
}

/// One file: every check the window makes, in lines.
pub fn check_file(p: &Path, expected: Option<(Expected, Source)>, keys: &[Key]) -> (i32, String) {
    let mut out = format!("{}\n", crate::host::shown(p));
    let FileFacts { gathered: g, facts, code } = match file_facts(p, expected, keys, &[], &AtomicBool::new(false)) {
        Ok(f) => f,
        Err(e) => {
            out.push_str(&format!("  error     {e}\n"));
            return (2, out);
        }
    };
    let (_, title, detail) = verdict::headline(&facts);
    let line = |label: &str, text: &str| format!("  {label:<9} {text}\n");
    for a in crate::hash::ALL {
        if let Some(d) = facts.digest(a) {
            out.push_str(&line(a.name(), d));
        }
    }
    let (_, c) = verdict::compare_line(&facts);
    if !c.is_empty() {
        out.push_str(&line("expected", &c));
    }
    let looked = format!("{0}.minisig, {0}.sig", g.name);
    out.push_str(&line("vibeware", &verdict::sig_line(&facts, &looked).1));
    out.push_str(&line("windows", &verdict::windows_line(&facts).1));
    match &g.mark {
        Ok(Some(m)) => {
            let url = m.host_url.as_deref().or(m.referrer_url.as_deref()).unwrap_or("(address not recorded)");
            out.push_str(&line("from", &format!("{url} ({} zone)", m.zone_name().unwrap_or("unknown"))));
        }
        Err(why) => out.push_str(&line("from", &format!("the download mark could not be read: {why}"))),
        Ok(None) => {}
    }
    out.push_str(&line("verdict", &format!("{title}: {detail}")));
    (code, out)
}

pub fn exit_code(t: Tone) -> i32 {
    match t {
        Tone::Ok => 0,
        Tone::Danger => 1,
        _ => 2,
    }
}

fn check_folder(dir: &Path, keys: &[Key]) -> (i32, String) {
    // The list the window would check it against (one that cannot be read now is an error).
    match sums::folder_sums(dir) {
        Ok((Some((s, sums)), _)) => check_list(dir, &s, &sums, keys),
        Ok((None, Some(why))) => (2, format!("{}\n  error     {}: nothing to check against\n", crate::host::shown(dir), crate::minisign::clean(&why, 600))),
        Ok((None, None)) => (2, format!("{}\n  error     no checksum file in this folder (SHA256SUMS and the like): nothing to check against\n", crate::host::shown(dir))),
        Err(e) => (2, format!("{}\n  error     {e}\n", crate::host::shown(dir))),
    }
}

/// Every file a checksum file lists: one line for each that does not match, then the counts and
/// what they prove: verified only when the list's own signature checks out (and no match is by
/// MD5 or SHA-1), else intact (exit 3).
pub fn check_list(dir: &Path, sums_path: &Path, s: &expected::Sums, keys: &[Key]) -> (i32, String) {
    let mut out = format!("{}\n", crate::host::shown(sums_path));
    let f = match list_facts(&ByName, dir, sums_path, s, keys, true, &AtomicBool::new(false), &mut |_| {}) {
        Ok(f) => f,
        Err(e) => return (2, format!("{out}  error     {e}\n")),
    };
    // A line that cannot be read cannot vouch for its file: it fails the check.
    for (n, why) in &s.skipped {
        out.push_str(&format!("  UNREADABLE line {n}: {why}\n"));
    }
    // Only the first reasons are kept; every such line still fails the check.
    if s.skipped_count > s.skipped.len() {
        out.push_str(&format!("  UNREADABLE and {} more lines\n", s.skipped_count - s.skipped.len()));
    }
    for item in &f.items {
        let rel = &item.rel;
        out.push_str(&match &item.state {
            ItemState::Mismatch => format!("  MISMATCH   {rel}\n"),
            ItemState::Unreadable(e) => format!("  UNREADABLE {rel}: {e}\n"),
            ItemState::Missing => format!("  MISSING    {rel}\n"),
            ItemState::Refused(why) => format!("  REFUSED    {rel} ({why})\n"),
            ItemState::NotListed => format!("  NOT LISTED {rel}\n"),
            ItemState::NotChecked => format!("  NOT CHECKED {rel}\n"),
        });
    }
    let shown = crate::minisign::clean(&f.name, 200);
    if let Some(Outcome::Tampered { signer, why }) = &f.sig {
        out.push_str(&format!("  BAD SIGNATURE {shown}.minisig ({signer}'s key): {why}\n"));
    }
    let other = s.skipped_count + f.unreadable + f.refused;
    out.push_str(&format!("  {} matched, {} mismatch, {} missing, {} not listed, {other} unreadable or refused\n", f.matched, f.mismatch, f.missing, f.not_listed));
    if let Some((_, why)) = &f.verdict {
        out.push_str(&format!("  verdict   {why}\n"));
    }
    (f.code, out)
}

/// What became of one listed (or unlisted) file of a checksum list that did not match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ItemState {
    /// Listed and there, and its hash differs.
    Mismatch,
    /// Listed and there, and it could not be read (the hashing's words).
    Unreadable(String),
    /// Listed, not there.
    Missing,
    /// Listed with a path VibeVerify will not follow, or in a folder it did not look into (why).
    Refused(String),
    /// There, not listed.
    NotListed,
    /// Listed and there, never looked at: the check stopped first (`ListFacts::not_checked`).
    NotChecked,
}

/// One file of a list check that is not a match: its path relative to the list's folder (`/`
/// between parts, as the list or the folder's own listing spells it) and what became of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListItem {
    pub rel: String,
    pub state: ItemState,
}

/// How far a list check has come: files hashed of those to hash, and their bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListProgress {
    pub files_done: u64,
    pub files_total: u64,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

/// A checksum list's check as facts: what `check_list` prints, and what the command line
/// companion reports as JSON.
#[derive(Clone, Debug, PartialEq)]
pub struct ListFacts {
    /// The list's own file name, exactly (lossy for a name Unicode cannot spell).
    pub name: String,
    /// Every file that is not a match, in the check's order (the list's lines, then the files not
    /// listed).
    pub items: Vec<ListItem>,
    pub matched: usize,
    pub mismatch: usize,
    pub missing: usize,
    pub not_listed: usize,
    /// Listed files there that could not be read.
    pub unreadable: usize,
    /// Lines naming a path VibeVerify will not follow, or a file in a folder it did not look into.
    pub refused: usize,
    /// Listed files there never looked at: the check was stopped first, or a limit of the run was
    /// reached (the command line's deadline and row cap; `--check` and the window never stop).
    pub not_checked: usize,
    /// Matches by MD5 or SHA-1.
    pub weak: usize,
    /// The list's own minisign signature, over the very lines checked; None: none beside it.
    pub sig: Option<Outcome>,
    /// What the matches prove (the list view's words), when nothing failed and something matched.
    pub verdict: Option<(Tone, String)>,
    /// The hashing was stopped (`cancel`) before every listed file was looked at.
    pub stopped: bool,
    /// `--check`'s number: 0 verified, 1 a check failed, 2 nothing to check against (or stopped
    /// before anything failed), 3 intact, not verified.
    pub code: i32,
}

/// Every file a checksum list names in `dir` (and the files there it does not name), checked, as
/// facts, every file reached by `reach`: the folder listed and each listed file hashed by it, or
/// left unopened and refused when it says why (the command line's guard; `--check` and the window
/// refuse none). `cancel` stops the walk and the hashing between files and blocks;
/// `progress` hears after each file hashed. `online`: go into online-only cloud folders the list
/// names, as the window does (listing one fetches its listing); without it such a
/// folder is not gone into (the command line companion reads nothing that is not on this PC). The
/// files the list names in a folder left out, for that or as a link or one that could not be read,
/// are refused with the folder's reason (without `online` a word: `online_only`, `link`, `io`)
/// rather than called missing.
/// `Err`: the folder could not be listed (or the walk was stopped: "Stopped").
#[allow(clippy::too_many_arguments)]
pub fn list_facts(
    reach: &dyn Reach,
    dir: &Path,
    sums_path: &Path,
    s: &expected::Sums,
    keys: &[Key],
    online: bool,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(ListProgress),
) -> Result<ListFacts, String> {
    use std::sync::atomic::Ordering;
    let name = sums_path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let leave = sums::own_files(&name);
    let listing = reach.list(dir, &leave, online.then_some(s), cancel)?;
    let plan: Vec<Planned> = sums::plan(s, &listing);
    let mut f = ListFacts { name, items: Vec::new(), matched: 0, mismatch: 0, missing: 0, not_listed: 0, unreadable: 0, refused: 0, not_checked: 0, weak: 0, sig: None, verdict: None, stopped: false, code: 2 };
    let mut at = ListProgress::default();
    for p in &plan {
        if let Planned::Check { size, .. } = p {
            at.files_total += 1;
            at.bytes_total += size;
        }
    }
    progress(at);
    for p in plan {
        match p {
            // Stopped (or a limit of the run reached): every file still to hash is said, not
            // checked; the lines that need no reading are judged all the same.
            Planned::Check { rel, .. } if f.stopped => {
                f.not_checked += 1;
                f.items.push(ListItem { rel, state: ItemState::NotChecked });
            }
            Planned::Check { rel, path, expected, size } => {
                let hashed = match reach.hash(&path, expected.algo, cancel) {
                    Ok(h) => h,
                    Err(Unhashed::Refused(why)) => {
                        f.refused += 1;
                        f.items.push(ListItem { rel, state: ItemState::Refused(why) });
                        continue;
                    }
                    Err(Unhashed::NotChecked) => {
                        f.stopped = true;
                        f.not_checked += 1;
                        f.items.push(ListItem { rel, state: ItemState::NotChecked });
                        continue;
                    }
                };
                match hashed {
                    Err(crate::hash::HashError::Cancelled) => {
                        f.stopped = true;
                        f.not_checked += 1;
                        f.items.push(ListItem { rel, state: ItemState::NotChecked });
                    }
                    Ok(h) if h.get(expected.algo).is_some_and(|d| expected::compare(&expected, d).matches) => {
                        f.matched += 1;
                        f.weak += usize::from(expected.algo.weak());
                    }
                    Ok(_) => {
                        f.mismatch += 1;
                        f.items.push(ListItem { rel, state: ItemState::Mismatch });
                    }
                    Err(e) => {
                        f.unreadable += 1;
                        f.items.push(ListItem { rel, state: ItemState::Unreadable(e.to_string()) });
                    }
                }
                if !f.stopped {
                    at.files_done += 1;
                    at.bytes_done += size;
                    progress(at);
                }
            }
            Planned::Missing { rel, .. } => {
                f.missing += 1;
                f.items.push(ListItem { rel, state: ItemState::Missing });
            }
            // In a folder that was not looked into: refused with that folder's reason, for the
            // command line companion as one of its words.
            Planned::Unseen { rel, why } => {
                let why = match why.as_str() {
                    _ if online => format!("its folder was left out: {why}"),
                    w if w.starts_with("online only") => "online_only".into(),
                    w if w.starts_with("a link") => "link".into(),
                    _ => "io".into(),
                };
                f.refused += 1;
                f.items.push(ListItem { rel, state: ItemState::Refused(why) });
            }
            Planned::Refused { rel, why } => {
                f.refused += 1;
                f.items.push(ListItem { rel, state: ItemState::Refused(why) });
            }
            Planned::Extra { rel, .. } => {
                f.not_listed += 1;
                f.items.push(ListItem { rel, state: ItemState::NotListed });
            }
        }
    }
    f.stopped |= cancel.load(Ordering::Relaxed) && at.files_done < at.files_total;
    // The list's own signature, over the very lines checked (a list changed since does not count).
    f.sig = reach.list_signature(sums_path, keys, &|now| now == s);
    let failed = f.mismatch + f.missing + f.unreadable + f.refused + s.skipped_count > 0 || matches!(f.sig, Some(Outcome::Tampered { .. }));
    f.code = if failed {
        1
    } else if f.matched == 0 || f.stopped {
        2
    } else {
        // The same words as the window's list view (and why a signature did not count).
        let v = verdict::list_verdict(&crate::minisign::clean(&f.name, 200), f.sig.as_ref(), f.weak);
        let code = if v.0 == Tone::Ok { 0 } else { 3 };
        f.verdict = Some(v);
        code
    };
    Ok(f)
}
