//! VibeVerify: is this file the one you meant to get? A VibeWare app: Rust and Slint on the software renderer,
//! one small exe, no runtime beside it.

pub mod authenticode;
pub mod cert;
pub mod check;
pub mod cli;
// The command line's shared plumbing is the vibeware-cli library, the same for every
// VibeWare app; the module names are the ones these files had here.
pub use vibeware_cli::{cli_core, cli_guard, cli_runs};
pub mod companion;
pub mod controller;
pub mod der;
pub mod expected;
pub mod hash;
pub mod host;
pub mod inspect;
pub mod minisign;
pub mod motw;
pub mod portable;
pub mod prefs;
pub mod sums;
pub mod text;
pub mod time;
pub mod trust;
pub mod verdict;
pub mod x509;

use serde::{Deserialize, Serialize};
use slint::ComponentHandle;

slint::include_modules!();

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A minisign public key the user added, with the name they gave it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedKey {
    pub name: String,
    pub key: String,
}

/// What the window remembers between runs (prefs.json in %APPDATA%\com.tedkj.vibeverify).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// "dark" or "light" once the user has picked one; until then the system's choice.
    pub theme: Option<String>,
    /// The hashes computed beside SHA-256 (which always is).
    pub sha512: bool,
    pub sha1: bool,
    pub md5: bool,
    /// Other publishers' minisign keys.
    pub keys: Vec<SavedKey>,
}

impl Prefs {
    pub fn dark(&self) -> bool {
        match self.theme.as_deref() {
            Some("dark") => true,
            Some("light") => false,
            _ => host::system_dark(),
        }
    }

    /// The algorithms a pass computes: SHA-256 and the ones switched on.
    pub fn algos(&self) -> Vec<hash::Algo> {
        let mut a = vec![hash::Algo::Sha256];
        if self.sha512 {
            a.push(hash::Algo::Sha512);
        }
        if self.sha1 {
            a.push(hash::Algo::Sha1);
        }
        if self.md5 {
            a.push(hash::Algo::Md5);
        }
        a
    }

    /// The keys signatures are checked with: VibeWare's (built in) first, then the user's.
    /// Saved keys that no longer parse are left out.
    pub fn keys(&self, vibeware: &minisign::Key) -> Vec<minisign::Key> {
        let mut v = vec![vibeware.clone()];
        v.extend(self.keys.iter().filter_map(|k| minisign::Key::parse(&k.name, &k.key).ok()).filter(|k| k.id != vibeware.id));
        v
    }

    /// The window's add of a key, as it is replayed onto prefs.json as the file is when it is
    /// written: a key with the same id already saved (the command line's `keys add` of the same
    /// key meanwhile) is not saved a second time.
    pub fn add_key(&mut self, saved: &SavedKey) {
        let id = minisign::Key::parse(&saved.name, &saved.key).map(|k| k.id);
        let there = self.keys.iter().any(|s| match (&id, minisign::Key::parse(&s.name, &s.key)) {
            (Ok(a), Ok(b)) => *a == b.id,
            _ => s.key == saved.key,
        });
        if !there {
            self.keys.push(saved.clone());
        }
    }
}

/// Bring the window's toast model to `want` in place, by id (X15RFTP): a toast whose id is gone
/// is removed, one that changed is set, a new one is added at its place. A toast that stays is
/// never removed and put back, so Slint keeps its element and a screen reader does not read a
/// standing error out again each time another toast comes or goes.
pub fn sync_toasts(model: &slint::VecModel<ToastItem>, want: Vec<ToastItem>) {
    use slint::Model;
    let mut i = 0;
    while i < model.row_count() {
        let id = model.row_data(i).map(|t| t.id);
        if want.iter().any(|w| Some(w.id) == id) {
            i += 1;
        } else {
            model.remove(i);
        }
    }
    for (at, w) in want.into_iter().enumerate() {
        match model.row_data(at) {
            Some(have) if have.id == w.id => {
                if have != w {
                    model.set_row_data(at, w);
                }
            }
            _ => model.insert(at.min(model.row_count()), w),
        }
    }
}

/// The window in its theme. The controller wires everything else (the theme toggle too: it
/// saves prefs off the window's thread).
pub fn window(prefs: prefs::Store<Prefs>) -> Result<AppWindow, slint::PlatformError> {
    let ui = AppWindow::new()?;
    let p = prefs.load();
    ui.global::<Theme>().set_dark(p.dark());
    ui.set_version(VERSION.into());
    Ok(ui)
}
