//! Hashes: SHA-256 always, SHA-512, SHA-1 and MD5 on request, every selected algorithm in one
//! pass over the file. Windows' own implementations (CNG, `bcrypt.dll`: SymCrypt, which uses the
//! CPU's SHA extensions where it has them), so no hashing crate rides along in the exe.
//!
//! A pass reads 1 MiB blocks on a reader thread while the caller's thread hashes the block before
//! it (two blocks in flight), reports progress per block, stops early on a cancel, and fails if
//! the file changed size or time while it was read: a hash of a file still being written is not
//! a hash of anything.

use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

/// The algorithms VibeVerify computes. The order is the order rows and checksum lines use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum Algo {
    Sha256,
    Sha512,
    Sha1,
    Md5,
}

pub const ALL: [Algo; 4] = [Algo::Sha256, Algo::Sha512, Algo::Sha1, Algo::Md5];

impl Algo {
    pub fn name(self) -> &'static str {
        match self {
            Algo::Sha256 => "SHA-256",
            Algo::Sha512 => "SHA-512",
            Algo::Sha1 => "SHA-1",
            Algo::Md5 => "MD5",
        }
    }

    /// Digest length in bytes.
    #[allow(clippy::len_without_is_empty)] // a digest's length: an algorithm is never "empty"
    pub fn len(self) -> usize {
        match self {
            Algo::Sha256 => 32,
            Algo::Sha512 => 64,
            Algo::Sha1 => 20,
            Algo::Md5 => 16,
        }
    }

    /// Length in hex characters.
    pub fn hex_len(self) -> usize {
        self.len() * 2
    }

    /// The algorithm a hex value of this many characters is (every supported one has its own).
    pub fn from_hex_len(n: usize) -> Option<Algo> {
        ALL.into_iter().find(|a| a.hex_len() == n)
    }

    /// SHA-1 and MD5 are broken for security: they only match old checksums.
    pub fn weak(self) -> bool {
        matches!(self, Algo::Sha1 | Algo::Md5)
    }

    /// Names as checksum files and labels spell them: "SHA256", "sha-256", "sha256sum", "MD5".
    pub fn from_label(s: &str) -> Option<Algo> {
        let t: String = s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase();
        let t = t.strip_suffix("sums").or_else(|| t.strip_suffix("sum")).unwrap_or(&t);
        match t {
            "sha256" | "sha2256" => Some(Algo::Sha256),
            "sha512" | "sha2512" => Some(Algo::Sha512),
            "sha1" => Some(Algo::Sha1),
            "md5" => Some(Algo::Md5),
            _ => None,
        }
    }

    fn cng(self) -> windows_sys::Win32::Security::Cryptography::BCRYPT_ALG_HANDLE {
        use windows_sys::Win32::Security::Cryptography::*;
        match self {
            Algo::Sha256 => BCRYPT_SHA256_ALG_HANDLE,
            Algo::Sha512 => BCRYPT_SHA512_ALG_HANDLE,
            Algo::Sha1 => BCRYPT_SHA1_ALG_HANDLE,
            Algo::Md5 => BCRYPT_MD5_ALG_HANDLE,
        }
    }
}

/// Lowercase hex of bytes.
pub fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push(D[(x >> 4) as usize] as char);
        s.push(D[(x & 15) as usize] as char);
    }
    s
}

/// One running hash (a CNG hash object).
pub struct Hasher {
    algo: Algo,
    h: windows_sys::Win32::Security::Cryptography::BCRYPT_HASH_HANDLE,
}

// SAFETY: a CNG hash object may be used from any thread, one call at a time (`&mut self`).
unsafe impl Send for Hasher {}

impl Hasher {
    pub fn new(algo: Algo) -> Hasher {
        use windows_sys::Win32::Security::Cryptography::BCryptCreateHash;
        let mut h = std::ptr::null_mut();
        // The pseudo handles need no provider to be opened; CNG allocates the object itself.
        let st = unsafe { BCryptCreateHash(algo.cng(), &mut h, std::ptr::null_mut(), 0, std::ptr::null(), 0, 0) };
        assert!(st >= 0 && !h.is_null(), "CNG could not create a {} hash ({st:#x})", algo.name());
        Hasher { algo, h }
    }

    pub fn algo(&self) -> Algo {
        self.algo
    }

    pub fn update(&mut self, data: &[u8]) {
        use windows_sys::Win32::Security::Cryptography::BCryptHashData;
        // CNG takes u32 lengths: feed anything larger in pieces.
        for chunk in data.chunks(1 << 30) {
            let st = unsafe { BCryptHashData(self.h, chunk.as_ptr(), chunk.len() as u32, 0) };
            assert!(st >= 0, "CNG hashing failed ({st:#x})");
        }
    }

    pub fn finish(self) -> Vec<u8> {
        use windows_sys::Win32::Security::Cryptography::BCryptFinishHash;
        let mut out = vec![0u8; self.algo.len()];
        let st = unsafe { BCryptFinishHash(self.h, out.as_mut_ptr(), out.len() as u32, 0) };
        assert!(st >= 0, "CNG could not finish the hash ({st:#x})");
        out
    }
}

impl Drop for Hasher {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Security::Cryptography::BCryptDestroyHash(self.h);
        }
    }
}

/// The digest of bytes in memory.
pub fn digest(algo: Algo, data: &[u8]) -> Vec<u8> {
    let mut h = Hasher::new(algo);
    h.update(data);
    h.finish()
}

/// Several algorithms fed together.
pub struct Multi {
    hashers: Vec<Hasher>,
}

impl Multi {
    /// Each algorithm once, in the order of `ALL`.
    pub fn new(algos: &[Algo]) -> Multi {
        let mut a: Vec<Algo> = algos.to_vec();
        a.sort();
        a.dedup();
        Multi { hashers: a.into_iter().map(Hasher::new).collect() }
    }

    pub fn update(&mut self, data: &[u8]) {
        for h in &mut self.hashers {
            h.update(data);
        }
    }

    pub fn finish(self) -> Vec<(Algo, String)> {
        self.hashers.into_iter().map(|h| (h.algo(), hex(&h.finish()))).collect()
    }
}

pub const BLOCK: usize = 1 << 20;

#[derive(Clone, Debug, PartialEq)]
pub enum HashError {
    Cancelled,
    /// The file could not be opened or read (the OS's words).
    Io(String),
    /// Its size or modification time changed while it was read.
    Changed,
}

impl std::fmt::Display for HashError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            HashError::Cancelled => write!(f, "Stopped"),
            HashError::Io(e) => write!(f, "{e}"),
            HashError::Changed => write!(f, "The file changed while it was read; check it again once it is complete"),
        }
    }
}

/// What a pass found: the hex digest per algorithm, how many bytes were read.
#[derive(Clone, Debug, PartialEq)]
pub struct Hashed {
    pub digests: Vec<(Algo, String)>,
    pub bytes: u64,
    /// The file's modification time when it was read (two passes of one file agree on it).
    pub modified: Option<SystemTime>,
    /// The file the bytes came from, and the path named at the end (R2-VER-1); None only in
    /// values made up by tests.
    pub id: Option<crate::host::FileId>,
}

impl Hashed {
    pub fn get(&self, a: Algo) -> Option<&str> {
        self.digests.iter().find(|(x, _)| *x == a).map(|(_, h)| h.as_str())
    }

    /// The revision the bytes came from (None: no id, only in values made up by tests).
    pub fn file_stamp(&self) -> Option<FileStamp> {
        Some(FileStamp { bytes: self.bytes, modified: self.modified, id: self.id? })
    }
}

/// Which revision of a file a check read: its size and modified time through the check's own
/// handle, and the file. Two checks of one file (the hashes and Windows') describe the same
/// bytes only when these agree: an edit in place keeps the id (SOL-VERIFY-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStamp {
    pub bytes: u64,
    pub modified: Option<SystemTime>,
    pub id: crate::host::FileId,
}

pub fn stamp(m: &std::fs::Metadata) -> (u64, Option<SystemTime>) {
    (m.len(), m.modified().ok())
}

/// Before anything is said about what `file` read (R2-VER-1): its size and time, through the
/// handle, are still `before`'s, and `path` still names that same file (same volume serial and
/// file id; a file renamed over the path while it was read, or written through another name, is
/// not the one the bytes came from). Windows not saying which file it is gives no answer either.
/// The file's id when all holds.
pub fn still_the_one(file: &std::fs::File, path: &Path, before: (u64, Option<SystemTime>)) -> Result<crate::host::FileId, HashError> {
    let io = |e: std::io::Error| HashError::Io(crate::host::io_words(&e));
    if stamp(&file.metadata().map_err(io)?) != before {
        return Err(HashError::Changed);
    }
    let unsure = || HashError::Io("Windows could not say whether the file read is still the one under this name".into());
    let read = crate::host::file_id(file).ok_or_else(unsure)?;
    let now = match crate::host::file_id_of(path) {
        Ok((_, Some(id))) => id,
        Ok((_, None)) => return Err(unsure()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(HashError::Changed),
        Err(e) => return Err(io(e)),
    };
    if now != read {
        return Err(HashError::Changed);
    }
    Ok(read)
}

/// Open for reading, sequential, sharing everything (a browser may still hold the file).
pub fn open(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
    std::fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_SEQUENTIAL_SCAN).open(path)
}

/// Something that sees every block `hash_file` reads (a minisign verifier).
pub type Tap<'a> = &'a mut dyn FnMut(&[u8]);

/// Hash `path` with `algos` in one pass. `extra` sees every block too (a minisign verifier),
/// `progress(done, total)` is called after each block, `cancel` is looked at between blocks.
pub fn hash_file(
    path: &Path,
    algos: &[Algo],
    mut extra: Option<Tap<'_>>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<Hashed, HashError> {
    let io = |e: std::io::Error| HashError::Io(crate::host::io_words(&e));
    let file = open(path).map_err(io)?;
    let before = file.metadata().map_err(io)?;
    if before.is_dir() {
        return Err(HashError::Io("This is a folder, not a file".into()));
    }
    let total = before.len();
    // A small file (most of a folder's) in one read: no reader thread, no 1 MiB buffers to
    // clear, no lanes. 20 000 small files would otherwise spend their time on setup.
    if total < BLOCK as u64 {
        let mut buf = Vec::with_capacity(total as usize + 1);
        (&file).take(BLOCK as u64).read_to_end(&mut buf).map_err(io)?;
        if cancel.load(Ordering::Relaxed) {
            return Err(HashError::Cancelled);
        }
        let mut m = Multi::new(algos);
        m.update(&buf);
        if let Some(x) = extra.as_mut() {
            x(&buf);
        }
        progress(buf.len() as u64, total.max(buf.len() as u64));
        if buf.len() as u64 != total {
            return Err(HashError::Changed);
        }
        let id = still_the_one(&file, path, stamp(&before))?;
        return Ok(Hashed { digests: m.finish(), bytes: total, modified: before.modified().ok(), id: Some(id) });
    }
    let mut hashers = Multi::new(algos).hashers;
    // More than one thing to compute per block (several algorithms, or a signature beside the
    // hashes): each on a thread of its own, so a pass goes at the slowest one's speed, not at
    // their sum. One alone is computed right here.
    let lanes = hashers.len() + usize::from(extra.is_some()) > 1;
    let mut done = 0u64;

    // The reader fills blocks ahead of the hasher; empty buffers come back to be reused.
    let (full_tx, full_rx) = std::sync::mpsc::sync_channel::<std::io::Result<Vec<u8>>>(2);
    let (empty_tx, empty_rx) = std::sync::mpsc::channel::<Vec<u8>>();
    for _ in 0..3 {
        let _ = empty_tx.send(vec![0u8; BLOCK]);
    }
    let stop = AtomicBool::new(false);
    let result = std::thread::scope(|s| {
        let (file, stop_r) = (&file, &stop);
        let reader = s.spawn(move || {
            let stop = stop_r;
            let mut f = file;
            while let Ok(mut buf) = empty_rx.recv() {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                buf.resize(BLOCK, 0);
                let mut n = 0;
                let r = loop {
                    match f.read(&mut buf[n..]) {
                        Ok(0) => break Ok(()),
                        Ok(k) => {
                            n += k;
                            if n == BLOCK {
                                break Ok(());
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(e) => break Err(e),
                    }
                };
                buf.truncate(n);
                let end = n == 0;
                let sent = match r {
                    Ok(()) => full_tx.send(Ok(buf)),
                    Err(e) => full_tx.send(Err(e)),
                };
                if sent.is_err() || end {
                    return;
                }
            }
        });
        type Lane<'s> = (std::sync::mpsc::SyncSender<Arc<Vec<u8>>>, std::sync::mpsc::Receiver<()>, std::thread::ScopedJoinHandle<'s, Hasher>);
        let mut workers: Vec<Lane> = Vec::new();
        if lanes {
            for h in hashers.drain(..) {
                let (tx, rx) = std::sync::mpsc::sync_channel::<Arc<Vec<u8>>>(1);
                let (ack_tx, ack_rx) = std::sync::mpsc::channel::<()>();
                let j = s.spawn(move || {
                    let mut h = h;
                    while let Ok(b) = rx.recv() {
                        h.update(&b);
                        if ack_tx.send(()).is_err() {
                            break;
                        }
                    }
                    h
                });
                workers.push((tx, ack_rx, j));
            }
        }
        let out = loop {
            if cancel.load(Ordering::Relaxed) {
                break Err(HashError::Cancelled);
            }
            match full_rx.recv() {
                Ok(Ok(buf)) if buf.is_empty() => break Ok(()),
                Ok(Ok(buf)) => {
                    let b = Arc::new(buf);
                    for w in &workers {
                        let _ = w.0.send(b.clone());
                    }
                    for h in &mut hashers {
                        h.update(&b);
                    }
                    if let Some(x) = extra.as_mut() {
                        x(&b);
                    }
                    // Every lane is done with the block before it goes back to be refilled.
                    for w in &workers {
                        let _ = w.1.recv();
                    }
                    let buf = Arc::try_unwrap(b).unwrap_or_else(|a| a.to_vec());
                    done += buf.len() as u64;
                    let _ = empty_tx.send(buf);
                    progress(done, total.max(done));
                }
                Ok(Err(e)) => break Err(io(e)),
                Err(_) => break Err(HashError::Io("The read stopped".into())),
            }
        };
        stop.store(true, Ordering::Relaxed);
        drop(full_rx); // unblocks a reader waiting to hand over a block
        drop(empty_tx);
        let _ = reader.join();
        for (tx, _, j) in workers {
            drop(tx);
            hashers.push(j.join().expect("a hashing lane stopped"));
        }
        out
    });
    result?;
    hashers.sort_by_key(|h| h.algo());
    if done != total {
        return Err(HashError::Changed);
    }
    let id = still_the_one(&file, path, stamp(&before))?;
    Ok(Hashed { digests: Multi { hashers }.finish(), bytes: done, modified: before.modified().ok(), id: Some(id) })
}
