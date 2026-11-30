//! A small JSON file the app remembers things in (theme, window choices, recent entries).
//! Missing or garbled means defaults, but a garbled file is never written over: the first write
//! keeps it aside as `prefs.json.broken` (replacing an older copy; VibeBackup BA-3, audit
//! VEA-6), and the window says so once it is true (a file that turns garbled while the window
//! is open too: `take_garbled`). A file that is there but cannot be read right now is never
//! overwritten, at exit neither. The window's changes are kept as changes, not as a merged
//! value: every write reads the file afresh and puts the unwritten changes onto what it read,
//! so another instance's prefs stay, even when this window started on defaults because the file
//! could not be read then (`blind`, sweep 2 C43; the family fix of R2-TRACE-1, ported for
//! R2-VER-4). Writes happen off the UI thread, whole or not at all.

use serde::Serialize;
use serde::de::DeserializeOwned;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

/// One change of this window's to the prefs (set a field, add a key), applied onto the newest
/// prefs right before each write. Always an absolute setter, never a toggle: it may be applied
/// onto several fresh reads before it is written.
pub type Change<T> = Arc<dyn Fn(&mut T) + Send + Sync>;

pub struct Store<T> {
    path: PathBuf,
    /// This window's changes that are not in the file yet, oldest first.
    changes: Arc<Mutex<Vec<Change<T>>>>,
    /// This window's prefs as last loaded, seen or written: what the changes go onto when the
    /// file is missing or garbled.
    own: Arc<Mutex<T>>,
    write: Arc<Mutex<()>>,
    /// `load` found the file garbled.
    broken: Arc<AtomicBool>,
    /// The file was there but could not be read at start and has not been read since (`sight`).
    blind: Arc<AtomicBool>,
    /// The garbled file `load` found (told at start); cleared once a good file is written.
    noted: Arc<AtomicBool>,
    /// A garbled file was kept aside and the good one not written yet.
    aside: Arc<AtomicBool>,
    /// A garbled file was kept aside and replaced that nobody has told the user about yet.
    garbled_new: Arc<AtomicBool>,
    /// How many changes were ever pushed onto `changes` (`change`, `queue`), counted under its
    /// lock: written ones are in the file, the rest still in `changes`, so `sight_counted` can say
    /// exactly how many of them the prefs it hands back hold.
    pushed: Arc<AtomicU64>,
    /// Stopped (`stop`): nothing more is written but a write already inside `write_atomic`; set
    /// at exit when the window stops waiting for its writer.
    stopped: Arc<AtomicBool>,
    /// How many writes landed (the prefs writer writes once per burst of changes).
    written: Arc<AtomicUsize>,
}

impl<T> Clone for Store<T> {
    fn clone(&self) -> Self {
        Store {
            path: self.path.clone(),
            changes: self.changes.clone(),
            own: self.own.clone(),
            write: self.write.clone(),
            broken: self.broken.clone(),
            blind: self.blind.clone(),
            noted: self.noted.clone(),
            aside: self.aside.clone(),
            garbled_new: self.garbled_new.clone(),
            pushed: self.pushed.clone(),
            stopped: self.stopped.clone(),
            written: self.written.clone(),
        }
    }
}

/// A lock that a panic elsewhere does not turn into a second one (the test rig flushes in Drop).
fn lock<X>(m: &Mutex<X>) -> MutexGuard<'_, X> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Where a garbled file is kept: `prefs.json.broken`.
pub fn broken_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".broken");
    path.with_file_name(name)
}

/// Defaults when the file is missing or garbled; an error when it is there but unreadable now.
pub fn read<T: DeserializeOwned + Default>(path: &Path) -> std::io::Result<T> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(serde_json::from_str(&t).unwrap_or_default()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.kind() == std::io::ErrorKind::InvalidData => Ok(T::default()),
        Err(e) => Err(e),
    }
}

/// Whole or not at all: a crash mid-write leaves the old file. The temp file is this process's
/// own, made new (never an existing file: a user's `SHA256SUMS.1234.tmp` is just a file, sweep
/// 2, C41), so a second instance writing at the same moment cannot write into it, and only
/// what this call made is removed when the write fails. It is on the disk (`sync_all`,
/// FlushFileBuffers) before it takes the name, so a power cut right after cannot leave the name
/// on zeros (FS10). std's rename replaces with POSIX semantics on NTFS: a reader holding the file
/// open does not block it, where MoveFileExW is refused. The new file takes the folder's
/// attributes and ACL, as before.
pub fn write_atomic(path: &Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut n = 0u32;
    let (tmp, mut f) = loop {
        let mut tmp = path.file_name().unwrap_or_default().to_os_string();
        tmp.push(format!(".{}-{n}.tmp", std::process::id()));
        let tmp = path.with_file_name(tmp);
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100 => n += 1,
            Err(e) => return Err(e),
        }
    };
    let r = f.write_all(body).and_then(|_| f.sync_all());
    drop(f);
    let r = r.and_then(|_| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

impl<T: Serialize + DeserializeOwned + Default + Clone + PartialEq + Send + 'static> Store<T> {
    pub fn new(path: PathBuf) -> Store<T> {
        Store {
            path,
            changes: Default::default(),
            own: Default::default(),
            write: Default::default(),
            broken: Default::default(),
            blind: Default::default(),
            noted: Default::default(),
            aside: Default::default(),
            garbled_new: Default::default(),
            pushed: Default::default(),
            stopped: Default::default(),
            written: Default::default(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The prefs, defaults when missing, garbled or unreadable now. Reads only (`--check` writes
    /// nothing); a garbled file is noted (`broken`) and kept aside by the first write; one that
    /// cannot be read now leaves the store `blind` until `sight` reads it.
    pub fn load(&self) -> T {
        let r = std::fs::read(&self.path);
        self.blind.store(matches!(&r, Err(e) if e.kind() != std::io::ErrorKind::NotFound), Ordering::SeqCst);
        let v = match r {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|_| {
                self.broken.store(true, Ordering::Relaxed);
                self.noted.store(true, Ordering::SeqCst);
                T::default()
            }),
            Err(_) => T::default(),
        };
        *lock(&self.own) = v.clone();
        v
    }

    /// The file could not be read at start and has not been since (`sight` tries again).
    pub fn blind(&self) -> bool {
        self.blind.load(Ordering::SeqCst)
    }

    /// While blind, the file once more. Once it can be read: the prefs as the next write makes
    /// them (what it holds, this window's own when it is gone or garbled, with this window's
    /// unwritten changes on top), and the store is no longer blind. None while it still cannot be
    /// read, and when it was never blind. Writes nothing.
    pub fn sight(&self) -> Option<T> {
        self.sight_counted().map(|(v, _)| v)
    }

    /// `sight`, and how many changes ever pushed (`pushed`) the prefs it hands back hold: every
    /// written one is in the file it read (it holds the store's write, so no write lands
    /// between), every unwritten one is put on, and the count is taken under the changes' lock
    /// while they are put on. The prefs writer tells the window that number, and the window puts
    /// on again exactly its own changes numbered above it (R2-VER-4): none twice, none skipped.
    pub fn sight_counted(&self) -> Option<(T, u64)> {
        if !self.blind() {
            return None;
        }
        let _w = lock(&self.write);
        let base: Option<T> = match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b).ok(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return None,
        };
        let mut v = match base {
            Some(v) => {
                *lock(&self.own) = v.clone();
                v
            }
            None => lock(&self.own).clone(),
        };
        let changes = lock(&self.changes);
        let n = self.pushed.load(Ordering::SeqCst);
        for f in changes.iter() {
            f(&mut v);
        }
        drop(changes);
        self.blind.store(false, Ordering::SeqCst);
        Some((v, n))
    }

    /// How many changes were ever pushed (`change`, `queue`), read under the changes' lock.
    pub fn pushed(&self) -> u64 {
        let _c = lock(&self.changes);
        self.pushed.load(Ordering::SeqCst)
    }

    /// `load` found the file garbled (the window tells the user).
    pub fn broken(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
    }

    /// Whether a garbled file was kept aside and replaced since this was last asked (not the one
    /// `load` found at start, which the window tells by `broken`): the window says so once.
    pub fn take_garbled(&self) -> bool {
        self.garbled_new.swap(false, Ordering::SeqCst)
    }

    /// One change of this window's: kept until it is in the file, and written now (`flush`). Call
    /// it off the UI thread (it reads the file).
    pub fn change(&self, f: Change<T>) {
        self.queue(f);
        self.flush();
    }

    /// One change of this window's, kept until it is in the file but not written now: the next
    /// `flush` writes it with every other change waiting, in order (one write for a burst, the
    /// last value of each setting winning). Counted (`pushed`) under the same lock it is pushed
    /// under. Never touches the disk, so the window's thread may call it.
    pub fn queue(&self, f: Change<T>) {
        let mut changes = lock(&self.changes);
        changes.push(f);
        self.pushed.fetch_add(1, Ordering::SeqCst);
    }

    /// From now on nothing is written: `flush` checks it after taking the store's write and again
    /// right before writing, so only a write already inside `write_atomic` can still land (whole
    /// or not at all; `settle` waits for it). Changes still waiting are lost, as they are when the
    /// process ends.
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
    }

    /// Whether `stop` was called.
    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// How many writes have landed (`write_file`).
    pub fn writes(&self) -> usize {
        self.written.load(Ordering::SeqCst)
    }

    /// The one way this store writes its file (`write_atomic`), a landed write counted here,
    /// where it happens, so every route that writes counts.
    fn write_file(&self, body: &[u8]) -> std::io::Result<()> {
        write_atomic(&self.path, body)?;
        self.written.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Waits until no write of this store is under way (takes the store's write and lets it go
    /// at once), at most `limit`: the test rig calls it after `finish_prefs` before its folder
    /// goes, so a write that was already inside `write_atomic` at a give-up has landed first.
    /// True when no write was under way by then.
    pub fn settle(&self, limit: std::time::Duration) -> bool {
        let until = std::time::Instant::now() + limit;
        loop {
            match self.write.try_lock() {
                Ok(_) | Err(std::sync::TryLockError::Poisoned(_)) => return true,
                Err(std::sync::TryLockError::WouldBlock) if std::time::Instant::now() < until => std::thread::sleep(std::time::Duration::from_millis(5)),
                Err(std::sync::TryLockError::WouldBlock) => return false,
            }
        }
    }

    /// Write the unwritten changes: read the file afresh, put every change onto it in order,
    /// write the result, and only then forget the changes. While the file cannot be read nothing
    /// is written and the changes wait for the next write (one still waiting at exit is lost:
    /// never this window's defaults over a file it could not read). A garbled file is kept aside
    /// first (never written over), and a garbled or missing one is replaced by this window's
    /// own prefs with the changes.
    pub fn flush(&self) {
        let _w = lock(&self.write);
        // Stopped while this waited for the write: nothing more lands.
        if self.stopped() {
            return;
        }
        let n = lock(&self.changes).len();
        if n == 0 {
            return;
        }
        let base = match std::fs::read(&self.path) {
            Ok(b) => match serde_json::from_slice::<T>(&b) {
                Ok(v) => Some(v),
                // Garbled: kept aside (replacing an older copy), never written over.
                Err(_) if std::fs::rename(&self.path, broken_path(&self.path)).is_ok() => {
                    self.aside.store(true, Ordering::SeqCst);
                    Some(lock(&self.own).clone())
                }
                Err(_) => None,
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(lock(&self.own).clone()),
            Err(_) => None,
        };
        let Some(mut v) = base else { return };
        let todo: Vec<Change<T>> = lock(&self.changes)[..n].to_vec();
        for f in &todo {
            f(&mut v);
        }
        // Stopped while the changes were read and applied: nothing lands. Only a write already
        // inside `write_atomic` can still land after a stop (whole or not at all).
        if self.stopped() {
            return;
        }
        let ok = serde_json::to_vec_pretty(&v).map(|b| self.write_file(&b).is_ok()).unwrap_or(false);
        if ok {
            lock(&self.changes).drain(..n);
            *lock(&self.own) = v;
            // Kept aside and replaced: now it is true to say so (unless it is the one told at start).
            if self.aside.swap(false, Ordering::SeqCst) && !self.noted.load(Ordering::SeqCst) {
                self.garbled_new.store(true, Ordering::SeqCst);
            }
            self.noted.store(false, Ordering::SeqCst);
        }
    }
}
