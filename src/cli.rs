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
            // A path that is not there is still a path (it says so later), not a hash.
            if let Some(s) = last.to_str().filter(|s| !s.contains(['\\', '/', '.'])) {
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

/// One file: every check the window makes, in lines.
pub fn check_file(p: &Path, expected: Option<(Expected, Source)>, keys: &[Key]) -> (i32, String) {
    let mut out = format!("{}\n", crate::host::shown(p));
    let g = match inspect::gather(p) {
        Ok(g) => g,
        Err(e) => {
            out.push_str(&format!("  error     {e}\n"));
            return (2, out);
        }
    };
    let mut facts = Facts::new(&g.name);
    facts.expected = match (&expected, &g.sidecar) {
        (Some(e), _) => Some(e.clone()),
        (None, Some(f)) => Some((Expected { algo: f.entry.algo, hex: f.entry.hex.clone() }, Source::File(f.path.clone()))),
        _ => None,
    };
    // The checksum file's own signature, over bytes that still give this file the value compared.
    if let Some((e, Source::File(list))) = &facts.expected {
        facts.list_sig = sums::list_signature(list, keys, &|s| sums::gives(p, list, s, e)).map(|(o, _)| o);
    }
    facts.expected_unread = g.sidecar_unread.clone();
    let mut algos = vec![Algo::Sha256];
    if let Some((e, _)) = &facts.expected {
        algos.push(e.algo);
    }
    let sig = match &g.signature {
        SigFile::Read { text, .. } => Some(text.clone()),
        _ => None,
    };
    let windows = std::thread::scope(|s| {
        let w = s.spawn(|| crate::authenticode::check(p));
        let pass = inspect::pass(p, g.exact_name.as_deref(), &algos, sig.as_deref(), keys, &AtomicBool::new(false), &mut |_, _| {});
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
    let (t, title, detail) = verdict::headline(&facts);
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
    // A file that could not be read (or changed while read) was not checked: 2, not 1. A match
    // that only shows the file arrived whole (the headline says "Intact"): 3.
    let code = match t {
        _ if matches!(facts.hashed, Some(Err(_))) => 2,
        Tone::Neutral if verdict::intact_only(&facts) => 3,
        t => exit_code(t),
    };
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
    match crate::controller::folder_sums(dir) {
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
    let name = sums_path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let mut out = format!("{}\n", crate::host::shown(sums_path));
    let leave = sums::own_files(&name);
    let listing = match sums::list_for(dir, &leave, s, &AtomicBool::new(false)) {
        Ok(l) => l,
        Err(e) => return (2, format!("{out}  error     {e}\n")),
    };
    let (mut ok, mut bad, mut missing, mut extra, mut other, mut weak) = (0, 0, 0, 0, 0, 0);
    // A line that cannot be read cannot vouch for its file: it fails the check.
    for (n, why) in &s.skipped {
        out.push_str(&format!("  UNREADABLE line {n}: {why}\n"));
    }
    // Only the first reasons are kept (IN-VibeVerify-1); every such line still fails the check.
    if s.skipped_count > s.skipped.len() {
        out.push_str(&format!("  UNREADABLE and {} more lines\n", s.skipped_count - s.skipped.len()));
    }
    other += s.skipped_count;
    for p in sums::plan(s, &listing) {
        match p {
            Planned::Check { rel, path, expected, .. } => match crate::hash::hash_file(&path, &[expected.algo], None, &AtomicBool::new(false), &mut |_, _| {}) {
                Ok(h) if h.get(expected.algo).is_some_and(|d| expected::compare(&expected, d).matches) => {
                    ok += 1;
                    weak += usize::from(expected.algo.weak());
                }
                Ok(_) => {
                    bad += 1;
                    out.push_str(&format!("  MISMATCH   {rel}\n"));
                }
                Err(e) => {
                    other += 1;
                    out.push_str(&format!("  UNREADABLE {rel}: {e}\n"));
                }
            },
            Planned::Missing { rel, .. } => {
                missing += 1;
                out.push_str(&format!("  MISSING    {rel}\n"));
            }
            Planned::Refused { rel, why } => {
                other += 1;
                out.push_str(&format!("  REFUSED    {rel} ({why})\n"));
            }
            Planned::Extra { rel, .. } => {
                extra += 1;
                out.push_str(&format!("  NOT LISTED {rel}\n"));
            }
        }
    }
    // The list's own signature, over the very lines checked (a list changed since does not count).
    let sig = sums::list_signature(sums_path, keys, &|now| now == s).map(|(o, _)| o);
    let shown = crate::minisign::clean(&name, 200);
    if let Some(Outcome::Tampered { signer, why }) = &sig {
        out.push_str(&format!("  BAD SIGNATURE {shown}.minisig ({signer}'s key): {why}\n"));
    }
    out.push_str(&format!("  {ok} matched, {bad} mismatch, {missing} missing, {extra} not listed, {other} unreadable or refused\n"));
    let failed = bad + missing + other > 0 || matches!(sig, Some(Outcome::Tampered { .. }));
    let code = if failed {
        1
    } else if ok == 0 {
        2
    } else {
        // The same words as the window's list view (and why a signature did not count, RVD3).
        let (t, why) = verdict::list_verdict(&shown, sig.as_ref(), weak);
        out.push_str(&format!("  verdict   {why}\n"));
        if t == Tone::Ok { 0 } else { 3 }
    };
    (code, out)
}
