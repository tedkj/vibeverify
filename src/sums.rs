//! Checksum files on disk: finding the one next to a download, creating `SHA256SUMS` for a
//! folder (GNU format, relative paths, a total order), and planning the check of one (every
//! listed file, the missing ones, the extra ones). Paths read from a checksum file are untrusted:
//! one that would leave its folder, name a stream or a device, or that Windows would read as
//! another name, is refused, never followed (a device-like or dotted name the folder's own
//! listing holds is that listed file: Windows 11 and archivers make `aux.c`).

use crate::expected::{self, Entry, Sums};
use crate::hash::Algo;
use std::path::{Component, Path, PathBuf};

/// The algorithm a checksum file's name implies, or None when the name is not a checksum
/// file's. `Some(None)`: a checksum file of no particular algorithm ("checksums.txt").
pub fn sums_kind(name: &str) -> Option<Option<Algo>> {
    let lower = name.to_ascii_lowercase();
    let base = lower.strip_suffix(".txt").unwrap_or(&lower);
    for (stem, algo) in [("sha256sums", Algo::Sha256), ("sha256sum", Algo::Sha256), ("sha512sums", Algo::Sha512), ("sha512sum", Algo::Sha512), ("sha1sums", Algo::Sha1), ("sha1sum", Algo::Sha1), ("md5sums", Algo::Md5), ("md5sum", Algo::Md5)] {
        if base == stem {
            return Some(Some(algo));
        }
    }
    if matches!(base, "checksums" | "checksum" | "sums" | "hashes") {
        return Some(None);
    }
    let ext = base.rsplit_once('.').map(|(_, e)| e)?;
    match ext {
        "sha256" | "sha256sum" | "sha256sums" => Some(Some(Algo::Sha256)),
        "sha512" | "sha512sum" | "sha512sums" => Some(Some(Algo::Sha512)),
        "sha1" | "sha1sum" => Some(Some(Algo::Sha1)),
        "md5" | "md5sum" => Some(Some(Algo::Md5)),
        "sums" => Some(None),
        _ => None,
    }
}

/// The checksum files that may hold `file`'s hash, in the order they are tried: the file's own
/// (`<file>.sha512`, `<file>.sha256`, ...: strongest first), then a folder's lists.
pub fn sidecars(file: &Path) -> Vec<(PathBuf, Option<Algo>)> {
    let Some(dir) = file.parent() else { return Vec::new() };
    let mut out: Vec<(PathBuf, Option<Algo>)> = Vec::new();
    for (ext, a) in [
        (".sha512", Algo::Sha512),
        (".sha512sum", Algo::Sha512),
        (".sha256", Algo::Sha256),
        (".sha256sum", Algo::Sha256),
        (".sha256.txt", Algo::Sha256),
        (".sha1", Algo::Sha1),
        (".md5", Algo::Md5),
        (".md5sum", Algo::Md5),
    ] {
        let mut s = file.as_os_str().to_os_string();
        s.push(ext);
        out.push((PathBuf::from(s), Some(a)));
    }
    for (name, a) in [
        ("SHA512SUMS", Some(Algo::Sha512)),
        ("SHA512SUMS.txt", Some(Algo::Sha512)),
        ("SHA256SUMS", Some(Algo::Sha256)),
        ("SHA256SUMS.txt", Some(Algo::Sha256)),
        ("sha256sum.txt", Some(Algo::Sha256)),
        ("SHA1SUMS", Some(Algo::Sha1)),
        ("MD5SUMS", Some(Algo::Md5)),
        ("checksums.txt", None),
        ("CHECKSUMS", None),
    ] {
        out.push((dir.join(name), a));
    }
    out
}

/// Windows names that are devices, wherever they appear ("NUL", "com1.txt").
fn device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.as_bytes()[3].is_ascii_digit())
        || ["COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"].contains(&stem.as_str())
}

/// A path from a checksum file as a safe relative path: `/` or `\` between parts, `./` ignored;
/// no absolute path, drive, `..`, stream (`:`), device, wildcard, or a part ending in a dot or a
/// space (Windows would drop it and open another file).
pub fn safe_rel(name: &str) -> Result<PathBuf, &'static str> {
    rel_of(name, true)
}

/// `safe_rel`; with `windows_names: false` without the two rules about names Windows reads as
/// others (devices, a trailing dot or space): for matching a line against the folder's own
/// listing, whose entries are files whatever they are called (`aux.c` on Windows 11), opened by
/// their verbatim paths.
fn rel_of(name: &str, windows_names: bool) -> Result<PathBuf, &'static str> {
    if name.is_empty() {
        return Err("names no file");
    }
    if name.starts_with(['/', '\\']) {
        return Err("an absolute path");
    }
    if name.contains(':') {
        return Err("a drive or a stream, not a file beside it");
    }
    let mut out = PathBuf::new();
    for part in name.split(['/', '\\']) {
        match part {
            "" | "." => continue,
            ".." => return Err("a path that leaves the folder"),
            p if windows_names && p.ends_with(['.', ' ']) => return Err("a name Windows would read as another"),
            p if p.chars().any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*') || c.is_control()) => return Err("a name Windows cannot have"),
            p if windows_names && device(p) => return Err("a device name"),
            p => out.push(p),
        }
    }
    if out.as_os_str().is_empty() {
        return Err("names no file");
    }
    debug_assert!(out.components().all(|c| matches!(c, Component::Normal(_))));
    Ok(out)
}

/// Case-blind comparison key of a relative path (Windows names): lower case, `\`.
pub fn key(rel: &Path) -> String {
    rel.to_string_lossy().replace('/', "\\").to_lowercase()
}

/// The entry for `file` in a checksum file at `sums_path`. A file's own sidecar may hold a bare
/// hash; a list's names are resolved against its folder. Several entries: the strongest
/// algorithm. Two different values for one algorithm are no longer skipped as "no answer" (the
/// search then moved on to another checksum file without a word): the first is the
/// entry and the other is among `Found::others`, where it is a mismatch (`verdict::contradicting`).
pub fn entry_for(file: &Path, sums_path: &Path, sums: &Sums) -> Option<Entry> {
    entry_in(file, sums_path, sums, file.parent().is_some_and(crate::host::case_sensitive))
}

/// `entry_for` with the file's folder already known to be case-sensitive or not (`exact`): the
/// command line companion tells that through the folder's own handle, never by its name.
pub fn entry_in(file: &Path, sums_path: &Path, sums: &Sums, exact: bool) -> Option<Entry> {
    let mut hits = lines_in(file, sums_path, sums, exact);
    hits.sort_by_key(|e| strength(e.algo));
    hits.first().map(|e| (*e).clone())
}

/// Every line of a checksum file at `sums_path` that is for `file`: a bare hash in the file's own
/// sidecar, or a line naming it (relative to the checksum file's folder, case-blind, as Windows
/// names files; in a case-sensitive folder spelt exactly as the file is, since another file there
/// may have the name in another case). `exact`: the file's folder is case-sensitive
/// (`host::case_sensitive`, or told through the folder's handle).
fn lines_in<'a>(file: &Path, sums_path: &Path, sums: &'a Sums, exact: bool) -> Vec<&'a Entry> {
    let Some(name) = file.file_name().map(|n| n.to_string_lossy().to_string()) else { return Vec::new() };
    let own_sidecar = sums_path.file_name().map(|n| n.to_string_lossy().to_lowercase()).is_some_and(|n| n.starts_with(&format!("{}.", name.to_lowercase())));
    let dir = sums_path.parent().unwrap_or(Path::new(""));
    let file_rel = file.parent().and_then(|p| p.strip_prefix(dir).ok()).map(|p| p.join(&name));
    let file_key = if exact { file_rel.map(|r| r.to_string_lossy().replace('\\', "/")) } else { file_rel.map(|r| key(&r)) };
    sums.entries
        .iter()
        .filter(|e| {
            if e.name.is_empty() {
                return own_sidecar && sums.entries.len() == 1;
            }
            // The file is there and named so (aux.c on Windows 11): no path is built from the
            // line, so only the rules that keep it inside the folder apply.
            match (rel_of(&e.name, false), &file_key) {
                (Ok(rel), Some(k)) if exact => rel.to_string_lossy().replace('\\', "/") == *k,
                (Ok(rel), Some(k)) => key(&rel) == *k,
                _ => false,
            }
        })
        .collect()
}

/// Whether a checksum file's lines give `file` the value `e`: a line for this file's name with
/// that algorithm and value, and none for it with that algorithm and another value. Bound to the
/// name, never "the value is in it somewhere" (a list read again may have changed).
pub fn gives(file: &Path, sums_path: &Path, sums: &Sums, e: &crate::expected::Expected) -> bool {
    gives_in(file, sums_path, sums, e, file.parent().is_some_and(crate::host::case_sensitive))
}

/// `gives`, `exact` saying whether the file's folder is case-sensitive (`entry_in`).
pub fn gives_in(file: &Path, sums_path: &Path, sums: &Sums, e: &crate::expected::Expected, exact: bool) -> bool {
    let lines: Vec<&Entry> = lines_in(file, sums_path, sums, exact).into_iter().filter(|x| x.algo == e.algo).collect();
    !lines.is_empty() && lines.iter().all(|x| x.hex.eq_ignore_ascii_case(&e.hex))
}

fn strength(a: Algo) -> u8 {
    match a {
        Algo::Sha512 => 0,
        Algo::Sha256 => 1,
        Algo::Sha1 => 2,
        Algo::Md5 => 3,
    }
}

/// The one file a checksum file is for, when it is for one, with its line: `x.iso.sha256` (or
/// `x.iso.md5.txt`) holding a bare hash is for x.iso; a list of one line for the file it names,
/// when every line of it could be read (else it is checked as a list, which says the bad lines and
/// fails). Only when that file is there.
pub fn companion(sums_path: &Path, sums: &Sums) -> Option<(PathBuf, Entry)> {
    let name = sums_path.file_name()?.to_string_lossy().to_string();
    let dir = sums_path.parent().unwrap_or(Path::new("."));
    let (c, e) = match sums.entries.as_slice() {
        [e] if e.name.is_empty() => {
            // The file's own name, from the checksum file's exact one (never through a lossy
            // string: a name with a lone surrogate is still that name).
            let base = if name.to_ascii_lowercase().ends_with(".txt") { sums_path.file_stem()? } else { sums_path.file_name()? };
            let stem = Path::new(base).file_stem().filter(|s| *s != base)?;
            (dir.join(stem), e)
        }
        [e] if sums.skipped_count == 0 => (dir.join(safe_rel(&e.name).ok()?), e),
        _ => return None,
    };
    c.is_file().then(|| (c, e.clone()))
}

/// A checksum file found for a file: where, and its line; and its other lines for that file (of
/// other algorithms): each is checked too, and one that does not match is a mismatch, as the same
/// list checked as a list says (`verdict::contradicting`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub path: PathBuf,
    pub entry: Entry,
    pub others: Vec<Entry>,
}

/// What is at a name a checksum file may have.
#[derive(Debug)]
pub enum Probe {
    /// Nothing (or no file) by that name.
    Absent,
    /// There, or maybe there, but it could not be read now (in use, access denied, a share's
    /// hiccup): unknown, never "no checksum file".
    Unreadable(String),
    /// Read: its lines, or why they are not a checksum file's.
    Read(Result<Sums, String>),
}

/// Look for a checksum file and read it whole (with the size cap). Blocking.
pub fn probe_sums(path: &Path, hint: Option<Algo>) -> Probe {
    use std::io::Read;
    match crate::host::look(path) {
        Ok(None) => return Probe::Absent,
        Err(why) => return Probe::Unreadable(why),
        Ok(Some(_)) => {}
    }
    // The look said it is there: an open that fails now is unknown, never "absent".
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return Probe::Unreadable(crate::host::io_words(&e)),
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > expected::MAX_SUMS_BYTES as u64 {
        return Probe::Read(Err(format!("Too large for a checksum file ({} MB)", len >> 20)));
    }
    let mut b = Vec::new();
    if let Err(e) = f.take(expected::MAX_SUMS_BYTES as u64 + 1).read_to_end(&mut b) {
        return Probe::Unreadable(crate::host::io_words(&e));
    }
    Probe::Read(expected::parse_sums(&b, hint))
}

/// Read a checksum file whole (with the size cap). Blocking.
pub fn read_sums(path: &Path, hint: Option<Algo>) -> Result<Sums, String> {
    match probe_sums(path, hint) {
        Probe::Read(r) => r,
        Probe::Unreadable(why) => Err(why),
        Probe::Absent => Err("No such file".into()),
    }
}

/// The first checksum file next to `file` that has a line for it; failing that, the first one
/// that is there but could not be read (name, why), so "none beside it" is never said of a
/// file nobody could read. Blocking (a share may be slow): call it off the UI thread.
pub fn find_expected(file: &Path) -> (Option<Found>, Option<(String, String)>) {
    find_expected_with(file, &probe_sums, file.parent().is_some_and(crate::host::case_sensitive))
}

/// `find_expected`, each checksum file looked at by `probe` (the window's: `probe_sums`, by name;
/// the command line companion's: through the guard, never by name) and `exact` saying whether the
/// file's folder is case-sensitive (`entry_in`).
pub fn find_expected_with(file: &Path, probe: &dyn Fn(&Path, Option<Algo>) -> Probe, exact: bool) -> (Option<Found>, Option<(String, String)>) {
    let mut unread = None;
    for (path, hint) in sidecars(file) {
        match probe(&path, hint) {
            Probe::Absent | Probe::Read(Err(_)) => {}
            Probe::Unreadable(why) => {
                unread.get_or_insert_with(|| (path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(), why));
            }
            Probe::Read(Ok(s)) => {
                if let Some(entry) = entry_in(file, &path, &s, exact) {
                    // Every other value for it: another algorithm's, or another of the same one.
                    let others = lines_in(file, &path, &s, exact).into_iter().filter(|e| !(e.algo == entry.algo && e.hex.eq_ignore_ascii_case(&entry.hex))).cloned().collect();
                    return (Some(Found { path, entry, others }), None);
                }
            }
        }
    }
    (None, unread)
}

/// The minisign signature beside a checksum file (`<list>.minisig`), checked over the list's
/// bytes as they are now, and only when those bytes still give what was used from it (`gives`):
/// the list may have changed since it was read, and a signature vouches only for the bytes it
/// covers. The outcome and the ID of the key it names; None when there is no signature beside it.
/// A signature there that cannot be gone by (unreadable, not minisign, a list name Unicode cannot
/// spell, the list no longer giving the value) is `Unsupported` with why, and no key ID, so the
/// window and `--check` can say why it did not count. Blocking.
pub fn list_signature(list: &Path, keys: &[crate::minisign::Key], still_gives: &dyn Fn(&Sums) -> bool) -> Option<(crate::minisign::Outcome, Option<[u8; 8]>)> {
    use std::io::Read;
    let look = |p: &Path| crate::host::look(p).map(|m| m.is_some());
    let read = |p: &Path, cap: usize| -> Option<Vec<u8>> {
        let mut b = Vec::new();
        std::fs::File::open(p).ok()?.take(cap as u64 + 1).read_to_end(&mut b).ok()?;
        (b.len() <= cap).then_some(b)
    };
    list_signature_with(list, keys, still_gives, &look, &read)
}

/// `list_signature`, the files looked at by `look` (whether a file is there: `Err(why)` when it
/// may be and cannot be told) and read by `read` (at most `cap` bytes; None when it could not be
/// read or holds more): the window's by name, the command line companion's through the guard.
pub fn list_signature_with(
    list: &Path,
    keys: &[crate::minisign::Key],
    still_gives: &dyn Fn(&Sums) -> bool,
    look: &dyn Fn(&Path) -> Result<bool, String>,
    read: &dyn Fn(&Path, usize) -> Option<Vec<u8>>,
) -> Option<(crate::minisign::Outcome, Option<[u8; 8]>)> {
    use crate::minisign::Outcome;
    let not = |why: &str| Some((Outcome::Unsupported(why.into()), None));
    let mut sig = list.as_os_str().to_os_string();
    sig.push(".minisig");
    let sig = PathBuf::from(sig);
    match look(&sig) {
        Ok(true) => {}
        Ok(false) => return None,
        Err(why) => return not(&format!("The signature file could not be read: {why}")),
    }
    let Some(raw) = read(&sig, crate::minisign::MAX_SIG_BYTES) else { return not("The signature file could not be read") };
    let Ok(text) = crate::minisign::decode_sig_file(&raw) else { return not("The signature file is not a minisign signature") };
    let Some(id) = crate::minisign::key_id_of(&text) else { return not("The signature file is damaged") };
    let Some(name) = list.file_name().and_then(|n| n.to_str()) else { return not("The checksum file's name has characters a signature cannot name") };
    let Some(bytes) = read(list, expected::MAX_SUMS_BYTES) else { return not("The checksum file could not be read again") };
    if !expected::parse_sums(&bytes, sums_kind(name).flatten()).is_ok_and(|s| still_gives(&s)) {
        return not("The checksum file changed since it was read; check it again");
    }
    Some((crate::minisign::verify_list(&text, keys, &bytes, name), Some(id)))
}

/// A checksum list found at a folder's top: its path and what it holds.
pub type FolderList = (PathBuf, Sums);

/// The checksum lists a folder may hold at its top, in the order they are used.
pub const FOLDER_SUMS: [&str; 6] = ["SHA256SUMS", "SHA256SUMS.txt", "SHA512SUMS", "SHA1SUMS", "MD5SUMS", "checksums.txt"];

/// The checksum list at a folder's top that names files, if any (window and command lines: moved
/// here from controller.rs, unchanged, so the command line companion reaches it without the
/// window's code). One that is there but cannot be read now is an error, never "no list": the
/// folder would be hashed as one without a list, and Create offered over a list nobody could read.
/// With no list, the second value says why one that is there was not used (it is
/// not a checksum file: garbled, too big), so the folder is never hashed without it
/// unsaid.
pub fn folder_sums(dir: &Path) -> Result<(Option<FolderList>, Option<String>), String> {
    folder_sums_with(dir, &probe_sums)
}

/// `folder_sums`, each list looked at by `probe` (the window's `probe_sums`, by name; the command
/// line companion's through the guard).
pub fn folder_sums_with(dir: &Path, probe: &dyn Fn(&Path, Option<Algo>) -> Probe) -> Result<(Option<FolderList>, Option<String>), String> {
    let mut unused = None;
    for n in FOLDER_SUMS {
        let s = dir.join(n);
        match probe(&s, sums_kind(n).flatten()) {
            Probe::Read(Ok(sums)) if sums.entries.iter().any(|e| !e.name.is_empty()) => return Ok((Some((s, sums)), None)),
            Probe::Unreadable(why) => return Err(format!("{n} in it could not be read: {why}")),
            Probe::Read(Err(why)) if unused.is_none() => unused = Some(format!("{n} in it is not a checksum file: {why}")),
            Probe::Read(Ok(s)) if unused.is_none() && s.skipped_count > 0 => unused = Some(format!("{n} in it is not a checksum file: none of its lines name a file and its hash")),
            _ => {}
        }
    }
    Ok((None, unused))
}

// ---------- folders ----------

/// One file of a folder listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// Relative to the root, `/` between parts (as a checksum file writes it).
    pub rel: String,
    pub path: PathBuf,
    pub size: u64,
    pub modified: Option<std::time::SystemTime>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub files: Vec<Listed>,
    /// What was left out and why: (relative path, reason).
    pub skipped: Vec<(String, String)>,
}

pub const MAX_FILES: usize = 200_000;

/// The files under `root`, every level, sorted by their relative path as a total order (byte
/// order of the UTF-8, as `LC_ALL=C sort`). Folders that are links or junctions are not gone into
/// (they can loop); names Windows holds but Unicode cannot spell are skipped and reported (their
/// path could not be written into a checksum file). `leave_out` (relative, case-blind) are not
/// listed: the checksum file itself and its signatures. Blocking.
pub fn list(root: &Path, leave_out: &[String], cancel: &std::sync::atomic::AtomicBool) -> Result<Listing, String> {
    walk(root, leave_out, &std::collections::HashSet::new(), cancel)
}

/// `list` for checking against `sums`: a folder the checksum file names files in is gone into
/// even when it is online only. Checking those files reads them anyway, and skipped
/// they would read "missing" though they are in the folder.
pub fn list_for(root: &Path, leave_out: &[String], sums: &Sums, cancel: &std::sync::atomic::AtomicBool) -> Result<Listing, String> {
    walk(root, leave_out, &listed_folders(sums), cancel)
}

/// The folders `sums` names files in, every level (`key` form).
pub fn listed_folders(sums: &Sums) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for e in &sums.entries {
        let Ok(rel) = rel_of(&e.name, false) else { continue };
        let mut at = rel.parent();
        while let Some(p) = at.filter(|p| !p.as_os_str().is_empty()) {
            if !out.insert(key(p)) {
                break;
            }
            at = p.parent();
        }
    }
    out
}

fn walk(root: &Path, leave_out: &[String], listed: &std::collections::HashSet<String>, cancel: &std::sync::atomic::AtomicBool) -> Result<Listing, String> {
    walk_by(&|d| Ok(Box::new(std::fs::read_dir(d)?)), root, leave_out, listed, cancel)
}

/// A folder's entries as Windows gives them, one by one, each of them maybe an error.
type Entries = Box<dyn Iterator<Item = std::io::Result<std::fs::DirEntry>>>;

/// `walk`, each folder opened by `read_dir` (`std::fs::read_dir`; the tests' own for a drive that
/// goes away halfway).
fn walk_by(read_dir: &dyn Fn(&Path) -> std::io::Result<Entries>, root: &Path, leave_out: &[String], listed: &std::collections::HashSet<String>, cancel: &std::sync::atomic::AtomicBool) -> Result<Listing, String> {
    use std::os::windows::fs::MetadataExt;
    let leave: Vec<String> = leave_out.iter().map(|s| s.replace('/', "\\").to_lowercase()).collect();
    let mut out = Listing::default();
    // Walked from the root's verbatim form, so every listed path opens the entry that was listed
    // (`end.`, `aux.c` on an older Windows). Only the root: making a whole path absolute would
    // drop a trailing dot from its last part.
    let root = crate::host::verbatim(&std::path::absolute(root).map_err(|e| crate::host::io_words(&e))?);
    let mut stack: Vec<(PathBuf, String)> = vec![(root.clone(), String::new())];
    let top = read_dir(&root).map_err(|e| crate::host::io_words(&e))?;
    drop(top);
    while let Some((dir, rel)) = stack.pop() {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("Stopped".into());
        }
        let unread = |e: &std::io::Error| (if rel.is_empty() { ".".into() } else { rel.clone() }, format!("could not be read: {}", crate::host::io_words(e)));
        let rd = match read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                out.skipped.push(unread(&e));
                continue;
            }
        };
        for e in rd {
            if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                return Err("Stopped".into());
            }
            // An error between two entries (the stick pulled, the connection gone) ends the folder
            // and is said: Windows can give the same error for ever.
            let e = match e {
                Ok(e) => e,
                Err(e) => {
                    out.skipped.push(unread(&e));
                    break;
                }
            };
            let name = e.file_name();
            let Some(n) = name.to_str() else {
                out.skipped.push((format!("{rel}{}", name.to_string_lossy()), "its name is not valid Unicode, so no checksum file can name it".into()));
                continue;
            };
            let r = format!("{rel}{n}");
            let (Ok(m), Ok(ft)) = (e.metadata(), e.file_type()) else {
                out.skipped.push((r, "could not be read".into()));
                continue;
            };
            const DIRECTORY: u32 = 0x10;
            if m.is_dir() || m.file_attributes() & DIRECTORY != 0 {
                match into_listed_folder(m.file_attributes(), ft.is_symlink(), listed.contains(&key(Path::new(&r)))) {
                    Ok(()) => stack.push((e.path(), format!("{r}/"))),
                    Err(why) => out.skipped.push((format!("{r}/"), why.into())),
                }
                continue;
            }
            if leave.contains(&r.replace('/', "\\").to_lowercase()) {
                continue;
            }
            out.files.push(Listed { rel: r, path: e.path(), size: m.len(), modified: m.modified().ok() });
            if out.files.len() > MAX_FILES {
                return Err(format!("More than {MAX_FILES} files: pick a smaller folder"));
            }
        }
    }
    out.files.sort_by(|a, b| a.rel.cmp(&b.rel));
    out.skipped.sort();
    Ok(out)
}

/// Whether the walk goes into a folder (its attributes, and whether Rust calls it a link), or
/// why not. A junction or a folder link (a name surrogate, Rust's `is_symlink`) can loop. A cloud
/// folder whose listing is not on this PC (OneDrive's RECALL_ON_OPEN, or RECALL_ON_DATA_ACCESS)
/// would be fetched over the network just by listing it, as VibeSpace and VibeRescue never do.
/// Other reparse points (OneDrive's folders that are here) are ordinary folders.
pub fn into_folder(attrs: u32, symlink: bool) -> Result<(), &'static str> {
    const REPARSE: u32 = 0x400;
    const RECALL_ON_OPEN: u32 = 0x4_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    if symlink && attrs & REPARSE != 0 {
        Err("a link to another folder; not gone into")
    } else if attrs & (RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0 {
        Err(ONLINE_ONLY)
    } else {
        Ok(())
    }
}

const ONLINE_ONLY: &str = "online only (in the cloud, not on this PC); not gone into, so nothing is downloaded";

/// `into_folder`, for a folder the checksum file names files in (`listed`) or not: an online-only
/// one it names is gone into all the same; a link never is.
pub fn into_listed_folder(attrs: u32, symlink: bool, listed: bool) -> Result<(), &'static str> {
    match into_folder(attrs, symlink) {
        Err(ONLINE_ONLY) if listed => Ok(()),
        x => x,
    }
}

/// The checksum file's own name and its signatures: never listed in it, never "extra".
pub fn own_files(sums_name: &str) -> Vec<String> {
    vec![sums_name.to_string(), format!("{sums_name}.minisig"), format!("{sums_name}.sig"), format!("{sums_name}.asc")]
}

/// GNU `sha256sum` lines: "<hex>  <relative path>\n" (two spaces: text mode, as sha256sum
/// writes by default). Windows names cannot hold `\` or a newline, so nothing needs escaping.
pub fn render(lines: &[(String, String)]) -> String {
    let mut s = String::new();
    for (hex, rel) in lines {
        s.push_str(hex);
        s.push_str("  ");
        s.push_str(rel);
        s.push('\n');
    }
    s
}

/// One line of a check: a listed file (found or missing, or refused), or an extra one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Planned {
    /// Listed and there: hash it with `algo` and compare.
    Check { rel: String, path: PathBuf, size: u64, expected: expected::Expected },
    /// Listed, not there.
    Missing { rel: String, expected: expected::Expected },
    /// Listed, in a folder the listing left out (a link, or one that could not be read), so
    /// whether it is there is not known: that folder's own reason.
    Unseen { rel: String, why: String },
    /// Listed with a path VibeVerify will not follow.
    Refused { rel: String, why: String },
    /// There, not listed.
    Extra { rel: String, path: PathBuf, size: u64 },
}

impl Planned {
    pub fn rel(&self) -> &str {
        match self {
            Planned::Check { rel, .. } | Planned::Missing { rel, .. } | Planned::Unseen { rel, .. } | Planned::Refused { rel, .. } | Planned::Extra { rel, .. } => rel,
        }
    }
}

/// What checking `sums` (read from a file in `root`) takes, given `root`'s listing: every entry
/// in its order, then the extra files in the listing's order. A file listed twice is checked
/// once per line (both must match).
pub fn plan(sums: &Sums, listing: &Listing) -> Vec<Planned> {
    // Case-blind, as Windows names files; but a case-sensitive folder can hold two names that
    // differ only in case: every one is kept, a line takes the one spelt
    // exactly as it is, and a line that fits several and none exactly is refused as ambiguous.
    let mut by_key: std::collections::HashMap<String, Vec<&Listed>> = std::collections::HashMap::new();
    for f in &listing.files {
        by_key.entry(key(Path::new(&f.rel))).or_default().push(f);
    }
    // The folders left out, with why (`rel/`, or `.` for the listed folder itself).
    let left_out: std::collections::HashMap<String, &str> = listing.skipped.iter().filter_map(|(r, why)| Some((key(Path::new(if r == "." { "" } else { r.strip_suffix('/')? })), why.as_str()))).collect();
    let mut chosen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut out = Vec::new();
    for e in &sums.entries {
        let expected = expected::Expected { algo: e.algo, hex: e.hex.clone() };
        let shown = crate::minisign::clean(&e.name, 300);
        match rel_of(&e.name, false) {
            Err(why) => out.push(Planned::Refused { rel: shown, why: why.into() }),
            Ok(rel) => {
                let exact = rel.to_string_lossy().replace('\\', "/");
                let found: Option<&Listed> = match by_key.get(&key(&rel)).map(Vec::as_slice) {
                    None | Some([]) => None,
                    Some([one]) => Some(*one),
                    Some(many) => match many.iter().find(|f| f.rel == exact) {
                        Some(f) => Some(*f),
                        None => {
                            out.push(Planned::Refused { rel: shown, why: "names several files that differ only in case".into() });
                            continue;
                        }
                    },
                };
                match (found, safe_rel(&e.name)) {
                    // In the folder's own listing: a file, whatever it is called (aux.c on Windows 11).
                    (Some(f), _) => {
                        chosen.insert(f.rel.as_str());
                        out.push(Planned::Check { rel: f.rel.clone(), path: f.path.clone(), size: f.size, expected })
                    }
                    (None, Err(why)) => out.push(Planned::Refused { rel: shown, why: why.into() }),
                    (None, Ok(_)) => {
                        // Its folder, or the nearest above it that was left out.
                        let k = key(&rel);
                        let why = k.rmatch_indices('\\').map(|(i, _)| &k[..i]).chain([""]).find_map(|d| left_out.get(d));
                        out.push(match why {
                            Some(why) => Planned::Unseen { rel: exact, why: why.to_string() },
                            None => Planned::Missing { rel: exact, expected },
                        })
                    }
                }
            }
        }
    }
    // Not listed: every file no line took (in a case-sensitive folder, the one of two names a line
    // did not spell, or both when the line was ambiguous).
    for f in &listing.files {
        if !chosen.contains(f.rel.as_str()) {
            out.push(Planned::Extra { rel: f.rel.clone(), path: f.path.clone(), size: f.size });
        }
    }
    out
}
