//! The answer, in words and a status colour, from what is known about a file. Pure: the window's
//! verdict card and rows and the command line's output all come from here, so they never
//! disagree, and every rule is a unit test.

use crate::authenticode::Verdict as Win;
use crate::expected::{self, Expected};
use crate::hash::{Algo, HashError, Hashed};
use crate::minisign::Outcome;

/// A status colour: only status carries one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// Nothing to say yet, or nothing wrong (ink).
    Neutral,
    /// Working on it.
    Busy,
    Ok,
    Warn,
    Danger,
}

/// Where an expected value came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Pasted,
    /// A checksum file: beside the download, or the list it was opened from (its path).
    File(std::path::PathBuf),
    /// The command line.
    Argument,
}

impl Source {
    pub fn words(&self) -> String {
        match self {
            Source::Pasted => "the pasted value".into(),
            // A checksum file's name from outside, only ever shown.
            Source::File(p) => crate::minisign::clean(&p.file_name().map(|n| n.to_string_lossy()).unwrap_or_default(), 200),
            Source::Argument => "the command line".into(),
        }
    }
}

/// How far a hash match goes (only a match has one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// A value the user gave (pasted, the command line): it is the file that value is for.
    Given,
    /// A checksum file whose own minisign signature checks out with VibeWare's key or one the
    /// user added: the publisher vouches for the value.
    SignedList,
    /// A checksum file with no signature that checks out: it shows the file arrived whole (it
    /// came from the same place as the download), not who made it.
    Unsigned,
    /// MD5 or SHA-1, from anywhere: both can be forged.
    Weak,
}

/// The proof a match gives; None when there is no match.
pub fn proof(f: &Facts) -> Option<Proof> {
    let (e, from) = f.expected.as_ref()?;
    if compare(f) != Compare::Match {
        return None;
    }
    Some(match from {
        _ if e.algo.weak() => Proof::Weak,
        Source::Pasted | Source::Argument => Proof::Given,
        Source::File(_) if matches!(f.list_sig, Some(Outcome::Good { .. })) => Proof::SignedList,
        Source::File(_) => Proof::Unsigned,
    })
}

/// A match is the best the file has, and it only shows the file arrived whole: `--check`'s
/// exit code 3 when the headline is not green for another reason.
pub fn intact_only(f: &Facts) -> bool {
    matches!(proof(f), Some(Proof::Unsigned | Proof::Weak))
}

/// The signature beside a file, as far as it is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sig {
    /// None found (`looked`: the names tried).
    None,
    Pending,
    /// The signature file could not be read.
    Unreadable(String),
    /// A GnuPG signature beside it, not checked (minisign only).
    Pgp,
    Done(Outcome),
}

/// Everything known about one file.
#[derive(Clone, Debug, PartialEq)]
pub struct Facts {
    pub name: String,
    /// Could not even look at it (gone, a folder, no access).
    pub error: Option<String>,
    /// While the bytes are read: (done, total).
    pub progress: Option<(u64, u64)>,
    pub hashed: Option<Result<Hashed, HashError>>,
    pub expected: Option<(Expected, Source)>,
    /// No value to compare with, but a checksum file beside it could not be read: its name
    /// and why (unknown, never "nothing beside it").
    pub expected_unread: Option<(String, String)>,
    /// The minisign signature on the checksum file the expected value came from
    /// (`<list>.minisig`), when there is one to go by (`sums::list_signature`).
    pub list_sig: Option<Outcome>,
    pub sig: Sig,
    /// None while it is being checked.
    pub windows: Option<Win>,
    /// The revision of the file Windows' answer is for: size, time, id (None: unknown, or the
    /// check failed).
    pub windows_on: Option<crate::hash::FileStamp>,
}

impl Facts {
    pub fn new(name: &str) -> Facts {
        Facts { name: name.into(), error: None, progress: None, hashed: None, expected: None, expected_unread: None, list_sig: None, sig: Sig::Pending, windows: None, windows_on: None }
    }

    /// Windows' answer, with the revision of the file it is for.
    pub fn set_windows(&mut self, (verdict, on): (Win, Option<crate::hash::FileStamp>)) {
        self.windows = Some(verdict);
        self.windows_on = on;
        self.tie();
    }

    /// The hashing and Windows' check each read the file the path named while they ran (each
    /// made sure of that itself); when those were two different files (it was replaced between
    /// them) or two revisions of one (written in place between them, its id kept),
    /// neither answer stands: the file changed while it was checked. Both must
    /// name the same size, time and id. Windows saying the name holds another file by the end of
    /// its check is the same news; any other failed check leaves the hashes standing.
    /// Call it whenever either answer arrives.
    pub fn tie(&mut self) {
        // The hashing itself found the file changed (within a pass, or a later pass reading
        // another revision): no answer of Windows' or a signature's stands beside that.
        if matches!(self.hashed, Some(Err(HashError::Changed))) {
            if self.windows.as_ref().is_some_and(|w| !matches!(w, Win::Error(_))) {
                self.windows = Some(Win::Error(crate::authenticode::CHANGED.into()));
            }
            if matches!(self.sig, Sig::Done(_)) {
                self.sig = Sig::Unreadable("not checked: the file changed while it was checked".into());
            }
            return;
        }
        let (Some(Ok(h)), Some(w)) = (&self.hashed, &self.windows) else { return };
        let changed = matches!(w, Win::Error(e) if e == crate::authenticode::CHANGED);
        if !changed && (matches!(w, Win::Error(_)) || (self.windows_on.is_some() && self.windows_on == h.file_stamp())) {
            return;
        }
        self.hashed = Some(Err(HashError::Changed));
        self.windows = Some(Win::Error(crate::authenticode::CHANGED.into()));
        if matches!(self.sig, Sig::Done(_)) {
            self.sig = Sig::Unreadable("not checked: the file changed while it was checked".into());
        }
    }

    pub fn digest(&self, a: Algo) -> Option<&str> {
        self.hashed.as_ref()?.as_ref().ok()?.get(a)
    }
}

/// How the expected value compares, as far as it is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Compare {
    NoValue,
    /// The algorithm is not computed yet (a pass is under way or needed).
    Pending,
    Match,
    Mismatch { differ: Vec<usize> },
}

pub fn compare(f: &Facts) -> Compare {
    let Some((e, _)) = &f.expected else { return Compare::NoValue };
    match f.digest(e.algo) {
        None => Compare::Pending,
        Some(actual) => {
            let c = expected::compare(e, actual);
            if c.matches { Compare::Match } else { Compare::Mismatch { differ: c.differ } }
        }
    }
}

/// A checksum file's other lines for this file (of other algorithms, `sums::Found::others`)
/// checked too: the first whose algorithm is computed and whose value does not match, when the
/// value compared with is that checksum file's. The caller compares with it instead, so the
/// answer is "does not match", as the same list checked as a list says (a
/// wrong SHA-256 line beside a right SHA-512 one was "intact", and signed it would have been
/// verified). None while nothing contradicts.
pub fn contradicting(f: &Facts, others: &[expected::Entry]) -> Option<Expected> {
    let (_, Source::File(_)) = f.expected.as_ref()? else { return None };
    others.iter().find_map(|o| {
        let e = Expected { algo: o.algo, hex: o.hex.clone() };
        let d = f.digest(o.algo)?;
        (!expected::compare(&e, d).matches).then_some(e)
    })
}

/// The verdict card: tone, headline, the sentence under it.
pub fn headline(f: &Facts) -> (Tone, String, String) {
    if let Some(e) = &f.error {
        return (Tone::Danger, "Could not open the file".into(), e.clone());
    }
    if let Some(Err(e)) = &f.hashed {
        return match e {
            HashError::Cancelled => (Tone::Neutral, "Stopped".into(), "Reading the file was stopped before it finished.".into()),
            HashError::Changed => (Tone::Danger, "The file changed while it was read".into(), "It may still be downloading. Check it again once it is complete.".into()),
            HashError::Io(m) => (Tone::Danger, "Could not read the file".into(), m.clone()),
        };
    }
    let cmp = compare(f);
    let from = f.expected.as_ref().map(|(_, s)| s.words()).unwrap_or_default();
    let algo = f.expected.as_ref().map(|(e, _)| e.algo.name()).unwrap_or("");
    // Danger first: any check that failed outranks the ones that passed.
    if let Compare::Mismatch { differ } = &cmp {
        return (Tone::Danger, "Does not match".into(), format!("Its {algo} differs from {from} in {} of {} characters: this is not the file that value is for.", differ.len(), algo_len(f)));
    }
    if let Sig::Done(Outcome::Tampered { signer, why }) = &f.sig {
        return (Tone::Danger, "The signature does not check out".into(), format!("{why}. Signed with {signer}'s key; do not trust this file."));
    }
    // The checksum file compared with was signed with a known key and changed since: the value
    // in it is not the publisher's.
    if let (Some((_, Source::File(_))), Some(Outcome::Tampered { signer, why })) = (&f.expected, &f.list_sig) {
        return (Tone::Danger, "The checksum file's signature does not check out".into(), format!("{why}. {from} was signed with {signer}'s key; do not trust the hash in it."));
    }
    if let Some(Win::Invalid { why, signer }) = &f.windows {
        let by = signer.as_ref().map(|s| format!(" (by {s})")).unwrap_or_default();
        return (Tone::Danger, "Windows signature invalid".into(), format!("Its code signature{by} fails: {why}."));
    }
    // Nothing turns green while a check that could still turn it red is under way: Windows',
    // the signature, and the expected value's algorithm (a second pass).
    if f.windows.is_none() || f.sig == Sig::Pending || f.hashed.is_none() || cmp == Compare::Pending {
        let detail = match f.progress {
            Some((d, t)) if t > 0 => format!("Reading the file: {} %", d * 100 / t),
            _ if f.hashed.is_some() && cmp != Compare::Pending => "Checking the signatures…".into(),
            _ => "Reading the file…".into(),
        };
        return (Tone::Busy, "Checking…".into(), detail);
    }
    // Then the good answers, strongest first.
    let also = if cmp == Compare::Match { format!(" Its {algo} matches {from} too.") } else { String::new() };
    if let Sig::Done(Outcome::Good { vibeware: true, product, version, .. }) = &f.sig {
        let what = match (product, version) {
            (Some(p), Some(v)) => format!(" · {p} {v}"),
            _ => String::new(),
        };
        return (Tone::Ok, format!("Signed by VibeWare{what}"), format!("The signature, its signed comment and the file name all check out with VibeWare's key.{also}"));
    }
    // A match is green when the value is the publisher's: given by the user, or in a checksum
    // file the publisher signed. One from an unsigned checksum file beside the download, or by
    // MD5 or SHA-1, only shows the file arrived whole (Ted's call, 2026-11-10).
    let proof = proof(f);
    match (proof, &f.list_sig) {
        (Some(Proof::Given), _) => return (Tone::Ok, format!("Match · {algo}"), format!("Its {algo} is exactly the one from {from}.")),
        (Some(Proof::SignedList), Some(Outcome::Good { signer, vibeware, .. })) => {
            let by = if *vibeware { "VibeWare's signature on that list checks out".to_string() } else { format!("the list's signature checks out with the key you added as {signer}'s") };
            return (Tone::Ok, "Match · signed list".into(), format!("Its {algo} is exactly the one in {from}, and {by}."));
        }
        _ => {}
    }
    if let Sig::Done(Outcome::Good { signer, names_file, .. }) = &f.sig {
        let named = if *names_file { " and names this file" } else { "" };
        return (Tone::Ok, format!("Signed by {signer} · a key you added"), format!("The minisign signature checks out with the key you added as {signer}'s{named}."));
    }
    match proof {
        Some(Proof::Weak) => {
            return (Tone::Neutral, format!("Intact · {algo}"), format!("Its {algo} is exactly the one from {from}, but MD5 and SHA-1 can be forged, so this doesn't show it is the file that value is for. Ask the publisher for the SHA-256."));
        }
        Some(Proof::Unsigned) => {
            let (why, todo) = (list_sig_why(&from, f.list_sig.as_ref()), list_sig_todo(f.list_sig.as_ref()));
            return (Tone::Neutral, format!("Intact · {algo}"), format!("Its {algo} is exactly the one in {from}, so it arrived whole. A checksum file from the same place doesn't show who made the file, and {why}. To settle that, {todo}."));
        }
        _ => {}
    }
    // Nothing proves it yet.
    let hint = "Paste the publisher's hash (Ctrl+V) to compare, or put its checksum file or signature beside it.";
    match &f.sig {
        Sig::Done(Outcome::WrongName { signed_for, signer }) => {
            return (Tone::Warn, "Signed for another file name".into(), format!("{signer}'s signature is genuine but was made for {signed_for}. Give the file that name to check it."));
        }
        Sig::Done(Outcome::UnknownKey { id }) => {
            return (Tone::Warn, "Not verified yet".into(), format!("It is signed with a key VibeVerify does not know (ID {id}). Add the publisher's key under Keys, or {}", lower_first(hint)));
        }
        _ => {}
    }
    match &f.windows {
        Some(Win::Signed { signer, .. }) => (Tone::Neutral, "Not verified yet".into(), format!("Windows trusts its publisher, {signer}; to be sure it is the file you meant, paste the publisher's hash.")),
        Some(Win::Untrusted { why, .. }) => (Tone::Warn, "Not verified yet".into(), format!("Its code signature is intact but {why}. {hint}")),
        _ => (Tone::Neutral, "Not verified yet".into(), hint.into()),
    }
}

/// Why a checksum file's own signature gives no proof, as a clause: `sig` is what
/// `sums::list_signature` found (None: no signature beside it). The one-file card, `--check` and
/// the list view all say it in these words.
pub fn list_sig_why(list: &str, sig: Option<&Outcome>) -> String {
    match sig {
        None => format!("{list} has no signature beside it ({list}.minisig)"),
        Some(Outcome::UnknownKey { id }) => format!("{list} is signed with a key VibeVerify does not know (ID {id})"),
        Some(Outcome::WrongName { signed_for, .. }) => format!("the signature on {list} is for {signed_for}, not for this name"),
        Some(Outcome::Unsupported(why) | Outcome::NotARelease { why, .. }) => format!("the signature on {list} can't be checked: {}", lower_first(why)),
        Some(Outcome::Tampered { .. }) => format!("the signature on {list} does not check out"),
        Some(Outcome::Good { .. }) => format!("{list} is signed and the signature checks out"),
    }
}

/// What settles who made the file when a list's signature did not count.
fn list_sig_todo(sig: Option<&Outcome>) -> &'static str {
    match sig {
        Some(Outcome::UnknownKey { .. }) => "add the publisher's key under Keys, or paste the hash from the publisher's site",
        _ => "paste the hash from the publisher's site",
    }
}

/// What the files that match a checksum file prove, as `--check`'s list run says it and the list
/// view shows it: verified only when the list's own signature checks out with a known key and no
/// match is by MD5 or SHA-1 (`weak`: how many are); a signature that does not check out is danger.
pub fn list_verdict(list: &str, sig: Option<&Outcome>, weak: usize) -> (Tone, String) {
    match sig {
        Some(Outcome::Tampered { signer, why }) => (Tone::Danger, format!("the signature on {list} does not check out: {}; it was signed with {signer}'s key, so do not trust the hashes in it", lower_first(why))),
        Some(Outcome::Good { .. }) if weak > 0 => (Tone::Neutral, format!("intact, not verified: {weak} of them by MD5 or SHA-1, which can be forged; ask the publisher for SHA-256")),
        Some(Outcome::Good { vibeware: true, .. }) => (Tone::Ok, format!("verified: {list} is signed with VibeWare's key and the signature checks out")),
        Some(Outcome::Good { signer, .. }) => (Tone::Ok, format!("verified: {list} is signed with the key you added as {signer}'s and the signature checks out")),
        other => {
            let tail = if matches!(other, Some(Outcome::UnknownKey { .. })) { "; add the publisher's key under Keys" } else { "" };
            (Tone::Neutral, format!("intact, not verified: {}, so this shows the files arrived whole, not who made them{tail}", list_sig_why(list, other)))
        }
    }
}

/// What the list view says when not every listed file checked out (red wins, as
/// in `--check`, which fails such a list whatever its signature). `matched` of the `listed`
/// files match; `failed` did not match, are missing, unreadable or refused; `damaged` lines of
/// the list could not be read; `stopped`: the hashing was stopped before the rest. Danger when
/// something failed or a line could not be read, neutral for a run that was only stopped. Never
/// verified. A stopped run never says "the rest did not check out": the rest were not looked
/// at.
pub fn list_incomplete(list: &str, matched: usize, listed: usize, failed: usize, damaged: usize, stopped: bool) -> (Tone, String) {
    let n = |v: usize| crate::time::group(v as u64);
    let head = if matched == listed {
        if listed == 1 { "the one listed file matches".to_string() } else { format!("all {} listed files match", n(listed)) }
    } else {
        format!("{} of the {} listed files {}", n(matched), n(listed), if matched == 1 { "matches" } else { "match" })
    };
    let lines = format!("{} {} of {list} could not be read", n(damaged), if damaged == 1 { "line" } else { "lines" });
    let bad = format!("{} did not check out", n(failed));
    let cut = "the check was stopped before the rest were looked at, so this is not verified";
    // None matched: "the rest" would be every one of them.
    if matched == 0 && failed > 0 && !stopped {
        let none = if listed == 1 { "the one listed file did not check out".to_string() } else { format!("none of the {} listed files checked out", n(listed)) };
        let and = if damaged > 0 { format!(" and {lines}") } else { String::new() };
        return (Tone::Danger, format!("{none}{and}, so this is not verified"));
    }
    match (failed > 0, damaged > 0, stopped) {
        (true, false, false) => (Tone::Danger, format!("{head}. The rest did not check out, so this is not verified")),
        (true, true, false) => (Tone::Danger, format!("{head}. The rest did not check out and {lines}, so this is not verified")),
        (false, true, false) => (Tone::Danger, format!("{head}, but {lines}, so this is not verified")),
        (true, false, true) => (Tone::Danger, format!("{head}, {bad}, and {cut}")),
        (true, true, true) => (Tone::Danger, format!("{head}, {bad}, {lines}, and {cut}")),
        (false, true, true) => (Tone::Danger, format!("{head}, but {lines}, and {cut}")),
        (false, false, _) => (Tone::Neutral, format!("{head}. The hashing was stopped before the rest were checked, so this is not verified")),
    }
}

fn algo_len(f: &Facts) -> usize {
    f.expected.as_ref().map(|(e, _)| e.algo.hex_len()).unwrap_or(0)
}

fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_lowercase().chain(c).collect(),
        None => String::new(),
    }
}

/// The Expected row's status.
pub fn compare_line(f: &Facts) -> (Tone, String) {
    let Some((e, from)) = &f.expected else {
        return match &f.expected_unread {
            Some((name, why)) => (Tone::Warn, format!("{} beside it could not be read: {why}", crate::minisign::clean(name, 200))),
            None => (Tone::Neutral, String::new()),
        };
    };
    match compare(f) {
        Compare::NoValue => (Tone::Neutral, String::new()),
        Compare::Pending => (Tone::Busy, format!("{} from {}; computing it…", e.algo.name(), from.words())),
        Compare::Match if !intact_only(f) => (Tone::Ok, format!("Match · {} from {}", e.algo.name(), from.words())),
        Compare::Match => (Tone::Neutral, format!("Intact · {} from {}", e.algo.name(), from.words())),
        Compare::Mismatch { differ } => (Tone::Danger, format!("Does not match: {} of {} characters differ ({} from {})", differ.len(), e.algo.hex_len(), e.algo.name(), from.words())),
    }
}

/// The VibeWare signature row.
pub fn sig_line(f: &Facts, looked: &str) -> (Tone, String) {
    match &f.sig {
        Sig::None => (Tone::Neutral, format!("No signature beside it (looked for {looked})")),
        Sig::Pending => (Tone::Busy, "Checking…".into()),
        Sig::Unreadable(why) => (Tone::Warn, format!("The signature file cannot be read: {why}")),
        Sig::Pgp => (Tone::Neutral, "A PGP signature beside it (not checked: VibeVerify checks minisign signatures)".into()),
        Sig::Done(o) => match o {
            Outcome::Good { signer, vibeware: true, product, version, timestamp, .. } => {
                let what = match (product, version) {
                    (Some(p), Some(v)) => format!(" · {p} {v}"),
                    _ => String::new(),
                };
                let when = timestamp.map(|t| format!(" · signed {}", crate::time::local(t))).filter(|s| s.len() > 9).unwrap_or_default();
                let _ = signer;
                (Tone::Ok, format!("Signed by VibeWare{what}{when}"))
            }
            Outcome::Good { signer, comment, names_file, .. } => {
                let named = if *names_file { "" } else { " (the signature does not name the file)" };
                (Tone::Ok, format!("Signed by {signer}{named} · {comment}"))
            }
            Outcome::WrongName { signer, signed_for } => (Tone::Warn, format!("{signer}'s signature is for {signed_for}, not this name")),
            Outcome::NotARelease { signer, why } => (Tone::Warn, format!("Signed with {signer}'s key, but not as a release: {why}")),
            Outcome::Tampered { why, .. } => (Tone::Danger, format!("Does not check out: {why}")),
            Outcome::UnknownKey { id } => (Tone::Warn, format!("Signed with an unknown key (ID {id})")),
            Outcome::Unsupported(why) => (Tone::Warn, why.clone()),
        },
    }
}

/// The Windows signature row.
pub fn windows_line(f: &Facts) -> (Tone, String) {
    match &f.windows {
        None => (Tone::Busy, "Checking…".into()),
        Some(Win::Signed { signer, catalog, note }) => {
            let how = if *catalog { " (in a Windows catalog)" } else { "" };
            let note = note.as_ref().map(|n| format!(" · {n}")).unwrap_or_default();
            (Tone::Ok, format!("Signed by {signer} · valid{how}{note}"))
        }
        Some(Win::NotSigned) => (Tone::Neutral, "Not signed".into()),
        Some(Win::NotSignable) => (Tone::Neutral, "None (not a kind of file Windows signs)".into()),
        Some(Win::Invalid { signer, why }) => {
            let by = signer.as_ref().map(|s| format!(" (by {s})")).unwrap_or_default();
            (Tone::Danger, format!("Signature invalid{by}: {why}"))
        }
        Some(Win::Untrusted { signer, why }) => {
            let by = signer.as_ref().map(|s| format!(" by {s}")).unwrap_or_default();
            (Tone::Warn, format!("Signed{by}, not trusted: {why}"))
        }
        Some(Win::Error(e)) => (Tone::Warn, format!("Could not be checked: {e}")),
    }
}
