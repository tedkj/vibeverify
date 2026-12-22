// VibeVerify: one process, no browser engine, the software renderer.
#![windows_subsystem = "windows"]

use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
use slint::{ComponentHandle, Timer};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;
use vibeverify::controller::{App, Deps};
use vibeverify::host;

thread_local! {
    /// The controller, for the wake-ups posted from other threads.
    static APP: RefCell<Option<Rc<App>>> = const { RefCell::new(None) };
}

/// The real release-list fetcher (WinHTTP), the exe's alone: it is in no test build, not the
/// lib's, not the integration tests', not this exe's own unit tests', so no test can go online
/// (tests/pe.rs checks this line).
#[cfg(not(test))]
mod net;

/// The window's Win32 handle, for `host::fit_to_work_area`.
fn hwnd_of(w: &slint::winit_030::winit::window::Window) -> Option<isize> {
    use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
    match w.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(h) => Some(h.hwnd.get()),
        _ => None,
    }
}

fn main() -> Result<(), slint::PlatformError> {
    // DLL hardening, first of all: every DLL loaded from here on comes from
    // System32, never from the exe's own folder (a USB stick's, which anyone holding it can write,
    // or the per-user install folder, which the user's own programs can write). The static imports are covered by the link flag
    // /DEPENDENTLOADFLAG:0x800 (build.rs).
    // SAFETY: a process-wide setting with a valid flag; nothing has been loaded by name yet.
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    // No Windows "No Disk" box: a file call on an empty card reader or drive gets its error back
    // instead of a modal box. tests/pe.rs checks this block comes next.
    // SAFETY: a process-wide setting with a valid flag, the bits already set kept.
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_FAILCRITICALERRORS, SetErrorMode};
        SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS);
    }
    // The exe's identity as this process started from it, taken now, before an install could
    // replace it, and handed to every check. Taken once, at the start, whichever
    // mode runs: `--check` and the other options have no install check, the window's About does.
    let started = vibeverify::trust::exe_identity();
    // The command line (cli.rs, read with args_os: a name that is not Unicode is still a path,
    // unless it starts with `--`):
    // an option the app does not take ends the process before any window or file (exit code 2,
    // "an error" for --check too), with its reason on the console it was started from, if any.
    let raw: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some(why) = vibeverify::cli::refused(&raw) {
        vibeverify::host::console_write(&format!("{why}\n\n{}", vibeverify::cli::USAGE));
        std::process::exit(2);
    }
    // Portable (a `portable` file beside the exe, or a removable disk) is decided before any
    // prefs are read, from the exe's final path.
    let exe = vibeverify::portable::final_path(&std::env::current_exe().unwrap_or_default());
    let args = vibeverify::cli::parse(&raw);
    // `--check` and `--help` write nothing: no probe file beside a portable exe, settings only read.
    #[allow(unused_mut)]
    let mut mode = vibeverify::portable::mode_for(&exe, &args);
    #[allow(unused_mut)]
    let mut paths = match &mode {
        vibeverify::portable::Mode::Installed => vibeverify::host::paths(),
        vibeverify::portable::Mode::Portable { dir } | vibeverify::portable::Mode::ReadOnly { dir } => vibeverify::portable::paths(dir),
    };
    // Live checks and measurements only: the app's folders in a place of the developer's choosing,
    // so nothing touches the real profile. It wins over portable. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(home) = std::env::var_os("VIBEVERIFY_DEV_HOME").map(std::path::PathBuf::from) {
        paths = vibeverify::host::Paths { config: home.join("config"), local_data: home.join("local") };
        mode = vibeverify::portable::Mode::Installed;
    }
    // The probe hands back the value it was asked about, and `main` goes on with that one only: the
    // old binding is gone (`dev_probe`).
    #[cfg(feature = "dev-hooks")]
    let paths = dev_probe(paths);
    // A portable copy whose folder cannot be written reads its saved settings and keeps changes in
    // memory: never the profile instead. One whose data folder is a link reads nothing through it.
    let prefs = vibeverify::portable::settings(&mode, &paths.config);
    let vibeware = vibeverify::minisign::Key::vibeware();

    // `VibeVerify.exe --check ...`: no window, an exit code for scripts.
    if args.check || args.help {
        // On standard error, so what a script reads stays as it is.
        if args.check
            && !args.help
            && let Some(note) = vibeverify::portable::link_note(&mode)
        {
            vibeverify::host::console_error(&note);
        }
        let keys = prefs.load().keys(&vibeware);
        let (code, out) = vibeverify::cli::run(&args, &keys);
        vibeverify::host::console_write(&out);
        std::process::exit(code);
    }

    let ui = vibeverify::window(prefs.clone())?;
    // The one place that names the real release-list fetcher (tests/pe.rs checks it): every test
    // hands the controller a fake, so no test goes online. This exe's unit-test build has no
    // `net` and never runs `main`: it gets a stand-in that fetches nothing.
    #[cfg(not(test))]
    let fetch = std::sync::Arc::new(net::fetch_release_list);
    #[cfg(test)]
    let fetch = std::sync::Arc::new(|_: &str| vibeverify::check::Fetched::Failed("a test build has no fetcher".into()));
    let w1 = ui.as_weak();
    let w2 = ui.as_weak();
    let w3 = ui.as_weak();
    let deps = Deps {
        prefs: prefs.clone(),
        vibeware,
        wake: Arc::new(|| {
            let _ = slint::invoke_from_event_loop(|| {
                APP.with(|a| {
                    let app = a.borrow().clone();
                    if let Some(app) = app {
                        app.pump();
                    }
                })
            });
        }),
        pick_files: Box::new(move || {
            let Some(ui) = w1.upgrade() else { return Vec::new() };
            let dialog = ui.window().with_winit_window(|w| rfd::FileDialog::new().set_parent(w)).unwrap_or_default();
            dialog.set_title("Open files to verify").pick_files().unwrap_or_default()
        }),
        pick_sums: Box::new(move || {
            let ui = w2.upgrade()?;
            let dialog = ui.window().with_winit_window(|w| rfd::FileDialog::new().set_parent(w)).unwrap_or_default();
            dialog.set_title("Open a checksum file (SHA256SUMS, *.sha256, *.md5...)").pick_file()
        }),
        pick_cert: Box::new(move |key| {
            let ui = w3.upgrade()?;
            let dialog = ui.window().with_winit_window(|w| rfd::FileDialog::new().set_parent(w)).unwrap_or_default();
            if key {
                dialog.set_title("Pick a private key to compare with the certificate").add_filter("Private keys", &["key", "pem", "der", "p8", "pk8"]).add_filter("All files", &["*"]).pick_file()
            } else {
                dialog.set_title("Inspect a certificate file").add_filter("Certificate files", &["pem", "crt", "cer", "der", "p7b", "p7c", "pfx", "p12", "csr", "req", "key"]).add_filter("All files", &["*"]).pick_file()
            }
        }),
        copy: Box::new(|t| vibeverify::host::copy_text(t).is_ok()),
        paste: Box::new(vibeverify::host::paste_text),
        reveal: Box::new(|p| vibeverify::host::reveal(p, true)),
        // The shell can take a moment: never on the window's thread.
        open_url: Box::new(|u| {
            let u = u.to_string();
            std::thread::spawn(move || {
                let _ = vibeverify::host::open_url(&u);
            });
        }),
        inspect: Arc::new(move |installed: &bool| vibeverify::trust::inspect_from(started, &vibeverify::trust::own_exe(), *installed)),
        fetch,
        release: vibeverify::check::Release::this(),
        mode,
    };
    let app = App::new(&ui, deps);
    APP.with(|a| *a.borrow_mut() = Some(app.clone()));

    // `VibeVerify.exe <file> [expected-hash]` (also Explorer's Send to).
    if let Some(e) = &args.error {
        app.toast(e.clone(), vibeverify::ToastKind::Error);
    }
    if !args.paths.is_empty() {
        app.open_paths(args.paths.clone(), args.expected.clone());
    }

    // Files dragged in from Explorer: highlight while they hover, open on drop.
    let dropped: Rc<RefCell<Vec<PathBuf>>> = Rc::default();
    // The window opens at its preferred size; on a small or highly scaled screen that runs past
    // the taskbar, so the first window event once it is on screen fits it into the monitor's work
    // area, once.
    let fitted = std::cell::Cell::new(false);
    {
        let (app, weak, dropped) = (app.clone(), ui.as_weak(), dropped.clone());
        ui.window().on_winit_window_event(move |window, event| {
            if !fitted.get() && window.with_winit_window(hwnd_of).flatten().and_then(host::fit_to_work_area).is_some() {
                fitted.set(true);
            }
            match event {
                WindowEvent::HoveredFile(_) => {
                    if let Some(ui) = weak.upgrade() {
                        ui.set_drop_hover(true);
                    }
                }
                WindowEvent::HoveredFileCancelled => {
                    if let Some(ui) = weak.upgrade() {
                        ui.set_drop_hover(false);
                    }
                }
                WindowEvent::DroppedFile(path) => {
                    // One event per file: collect them, act once the batch is in.
                    let first = dropped.borrow().is_empty();
                    dropped.borrow_mut().push(path.clone());
                    if first {
                        let (app, weak, dropped) = (app.clone(), weak.clone(), dropped.clone());
                        Timer::single_shot(Duration::from_millis(0), move || {
                            if let Some(ui) = weak.upgrade() {
                                ui.set_drop_hover(false);
                            }
                            let files = std::mem::take(&mut *dropped.borrow_mut());
                            app.open_paths(files, None);
                        });
                    }
                }
                _ => {}
            }
            EventResult::Propagate
        });
    }

    let ran = ui.run();
    // A change from the last moments, still on its way to disk: `finish_prefs` runs the last
    // flush itself, bounded. Nothing after it may take the store's write: with prefs.json on a
    // share that stopped answering, the writer still holds it in its read and the exit would hang.
    app.finish_prefs();
    // Then the store stopped: nothing is written after it, the writer's retry included.
    app.stop_prefs();
    APP.with(|a| *a.borrow_mut() = None);
    ran
}

/// Live checks only: with VIBEVERIFY_DEV_PROBE set, `main` writes the
/// app's data folders, one a line on stdout, and ends (exit 0) right after the dev home, before
/// any of them is used and before any window. Else it hands back the value it was given,
/// unchanged, and `main` goes on with it (`let paths = dev_probe(paths);`), so the folders the
/// probe names are the ones `main` uses. tests/pe.rs asks this before it starts the exe for real
/// (`run_exe`): every folder must be inside the scratch dev home it gave, so an override that is
/// gone, compiled out or too late fails there, by what the exe does.
#[cfg(feature = "dev-hooks")]
fn dev_probe(paths: vibeverify::host::Paths) -> vibeverify::host::Paths {
    use std::io::Write;
    if std::env::var_os("VIBEVERIFY_DEV_PROBE").is_some() {
        let mut out = std::io::stdout().lock();
        for f in [&paths.config, &paths.local_data] {
            let _ = writeln!(out, "{}", f.display());
        }
        let _ = out.flush();
        std::process::exit(0);
    }
    paths
}
