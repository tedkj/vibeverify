//! Everything VibeVerify learns about one file, in the order it learns it: what is cheap first
//! (size, the checksum file and signature beside it, the Mark of the Web), then one pass over the
//! bytes for the hashes and a minisign signature together. Blocking throughout: the window runs
//! these on workers, the command line runs them in turn.

use crate::hash::{self, Algo, HashError, Hashed};
use crate::minisign::{self, Key, Outcome};
use crate::{motw, sums};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::SystemTime;

/// The signature file next to a file, as found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigFile {
    /// Neither `<file>.minisig` nor `<file>.sig`.
    None,
    Read { path: PathBuf, text: String },
    Unreadable { path: PathBuf, why: String },
    /// A GnuPG signature: out of scope (spec), said so rather than called unreadable.
    Pgp { path: PathBuf },
}

/// What is known before the bytes are read.
#[derive(Clone, Debug, PartialEq)]
pub struct Gathered {
    pub path: PathBuf,
    /// The name for showing (lossy for names Unicode cannot spell).
    pub name: String,
    /// The name exactly, when it is valid Unicode: what a signed comment is compared with.
    pub exact_name: Option<String>,
    pub size: u64,
    pub modified: Option<SystemTime>,
    pub sidecar: Option<sums::Found>,
    /// No sidecar found, but one is there that could not be read: its name and why.
    pub sidecar_unread: Option<(String, String)>,
    pub signature: SigFile,
    /// The Mark of the Web; `Err(why)` when there may be one that could not be read.
    pub mark: Result<Option<motw::Mark>, String>,
    /// The file's drive cannot keep download marks (FAT, exFAT, a share without streams): no
    /// mark there says nothing (X15WFS-7). False when it can, or when that is not known.
    pub marks_lost: bool,
}

/// Size, time, the checksum file and signature beside it, and the Mark of the Web.
pub fn gather(path: &Path) -> Result<Gathered, String> {
    let m = std::fs::metadata(path).map_err(|e| crate::host::io_words(&e))?;
    if m.is_dir() {
        return Err("This is a folder".into());
    }
    let name_os = path.file_name().unwrap_or_default();
    let mut signature = SigFile::None;
    for p in minisign::signature_files(path) {
        match crate::host::look(&p) {
            Ok(Some(_)) => {
                signature = match read_capped(&p, minisign::MAX_SIG_BYTES as u64) {
                    Ok(b) if minisign::is_pgp(&b) => SigFile::Pgp { path: p },
                    r => match r.and_then(|b| minisign::decode_sig_file(&b)) {
                        Ok(text) => SigFile::Read { path: p, text },
                        Err(why) => SigFile::Unreadable { path: p, why },
                    },
                };
                break;
            }
            // There or maybe there, not readable now: unknown, never "no signature".
            Err(why) => {
                signature = SigFile::Unreadable { path: p, why };
                break;
            }
            Ok(None) => {}
        }
    }
    let (sidecar, sidecar_unread) = sums::find_expected(path);
    Ok(Gathered {
        path: path.to_path_buf(),
        name: name_os.to_string_lossy().into_owned(),
        exact_name: name_os.to_str().map(String::from),
        size: m.len(),
        modified: m.modified().ok(),
        sidecar,
        sidecar_unread,
        signature,
        mark: motw::read(path),
        marks_lost: crate::host::keeps_streams(path) == Some(false),
    })
}

fn read_capped(p: &Path, cap: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let f = std::fs::File::open(p).map_err(|e| crate::host::io_words(&e))?;
    let mut b = Vec::new();
    f.take(cap + 1).read_to_end(&mut b).map_err(|e| crate::host::io_words(&e))?;
    Ok(b)
}

/// What one pass over the bytes found.
#[derive(Clone, Debug, PartialEq)]
pub struct Pass {
    pub hashed: Result<Hashed, HashError>,
    /// The signature's outcome, when one was given to check (None also when the pass failed:
    /// a signature over bytes that could not be read is not decided).
    pub signature: Option<Outcome>,
}

/// Hash `path` with `algos`; with `sig` (a signature's text), verify it in the same pass.
pub fn pass(
    path: &Path,
    exact_name: Option<&str>,
    algos: &[Algo],
    sig: Option<&str>,
    keys: &[Key],
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(u64, u64),
) -> Pass {
    pass_with(&mut |tap| hash::hash_file(path, algos, tap, cancel, &mut *progress), exact_name, sig, keys)
}

/// `pass`, the bytes read by `hash` (one pass over the file, every block shown to the tap it is
/// given): the window's `hash::hash_file`, by name; the command line companion's reads the file
/// through the guard, in parts.
pub fn pass_with(hash: &mut dyn FnMut(Option<hash::Tap<'_>>) -> Result<Hashed, HashError>, exact_name: Option<&str>, sig: Option<&str>, keys: &[Key]) -> Pass {
    let prepared = sig.map(|t| minisign::prepare(t, keys));
    match prepared {
        None => Pass { hashed: hash(None), signature: None },
        Some(Err(outcome)) => {
            let hashed = hash(None);
            let signature = hashed.is_ok().then_some(outcome);
            Pass { hashed, signature }
        }
        Some(Ok(p)) => {
            let (hashed, ok) = {
                let mut v = p.verifier();
                let mut feed = |b: &[u8]| v.update(b);
                let hashed = hash(Some(&mut feed));
                let ok = hashed.is_ok() && v.finalize().is_ok();
                (hashed, ok)
            };
            let signature = match (&hashed, exact_name) {
                (Err(_), _) => None,
                (Ok(_), Some(n)) => Some(p.conclude(ok, n)),
                (Ok(_), None) => Some(Outcome::Unsupported("The file's name is not valid Unicode, so no signature can name it".into())),
            };
            Pass { hashed, signature }
        }
    }
}
