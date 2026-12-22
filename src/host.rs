//! The Windows side: the app's folders, the shell (web links, Explorer), the clipboard and the
//! system's light or dark mode. The same small set every VibeWare app carries (copied, not shared).

use std::path::{Path, PathBuf};

/// The app's own folders: settings in %APPDATA%, bulkier local state in %LOCALAPPDATA%.
#[derive(Clone, Debug)]
pub struct Paths {
    pub config: PathBuf,
    pub local_data: PathBuf,
}

pub const APP_ID: &str = "com.tedkj.vibeverify";

pub fn paths() -> Paths {
    paths_by(&known_folder)
}

/// `paths` for the command line: the known folders fetched without Windows checking that they are
/// there (`cli_guard::known_folder_unverified`). That check opens the folder, so AppData redirected
/// to a share would be contacted with the person's sign-in before anything judged its text; the
/// companion judges the text instead (`cli_guard::on_this_pc`).
pub fn paths_unverified() -> Paths {
    paths_by(&crate::cli_guard::known_folder_unverified)
}

/// The app's folders under the known folders `fetch` names (the environment's when it names none).
pub fn paths_by(fetch: &dyn Fn(&windows_sys::core::GUID) -> Option<PathBuf>) -> Paths {
    use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, FOLDERID_RoamingAppData};
    let env = |k: &str| std::env::var_os(k).map(PathBuf::from).unwrap_or_default();
    Paths {
        config: fetch(&FOLDERID_RoamingAppData).unwrap_or_else(|| env("APPDATA")).join(APP_ID),
        local_data: fetch(&FOLDERID_LocalAppData).unwrap_or_else(|| env("LOCALAPPDATA")).join(APP_ID),
    }
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn wide_path(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// A path from UTF-16 units as Windows hands them over (lone surrogates kept).
pub fn path_from_wide(units: &[u16]) -> PathBuf {
    PathBuf::from(<std::ffi::OsString as std::os::windows::ffi::OsStringExt>::from_wide(units))
}

pub fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
    // SAFETY: `id` is a valid GUID and `p` receives the string Windows allocates. It is read only
    // after a call that succeeded, up to its NUL, and freed once (CoTaskMemFree takes null too).
    unsafe {
        let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
        let ok = SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p) == 0;
        let out = if ok && !p.is_null() {
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            Some(PathBuf::from(<std::ffi::OsString as std::os::windows::ffi::OsStringExt>::from_wide(std::slice::from_raw_parts(p, len))))
        } else {
            None
        };
        CoTaskMemFree(p as *const _);
        out
    }
}

/// A web page in the default browser (About's link). https only: nothing else is ever handed
/// to the shell from here.
pub fn open_url(url: &str) -> Result<(), String> {
    if !url.starts_with("https://") {
        return Err(format!("Not a web address: {url}"));
    }
    shell_open(url)
}

/// An absolute path in its verbatim form (`\\?\C:\...`, `\\?\UNC\server\share\...`): Windows
/// then opens exactly the name given, never dropping a trailing dot or space and never reading
/// `aux.c` as a device. Other forms (already verbatim, `\\.\`, relative) come back as they are.
pub fn verbatim(p: &Path) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::path::{Component, Prefix};
    let w: Vec<u16> = p.as_os_str().encode_wide().collect();
    let head: &str = match p.components().next() {
        Some(Component::Prefix(pre)) => match pre.kind() {
            Prefix::Disk(_) => r"\\?\",
            Prefix::UNC(..) => r"\\?\UNC\",
            _ => return p.to_path_buf(),
        },
        _ => return p.to_path_buf(),
    };
    // A UNC path's own leading `\\` gives way to `\\?\UNC\`.
    let rest = if head.ends_with(r"UNC\") { &w[2..] } else { &w[..] };
    PathBuf::from(OsString::from_wide(&head.encode_utf16().chain(rest.iter().copied()).collect::<Vec<u16>>()))
}

/// The path to read a path handed in by (a drop, a pick, the command line): absolute, `/` as
/// `\`, in its verbatim form, so Windows opens exactly the name given. The plain way of making
/// it absolute (`std::path::absolute`, GetFullPathName) drops a trailing dot or space from the
/// last part and so opens another file (`end.` became `end`). Only a path with `..` (or a
/// drive-relative `C:x`) is resolved by Windows first.
pub fn exact(p: &Path) -> PathBuf {
    use std::path::Component;
    let joined = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().map(|d| d.join(p)).unwrap_or_else(|_| p.to_path_buf()) };
    if !joined.is_absolute() || joined.components().any(|c| c == Component::ParentDir) {
        return verbatim(&std::path::absolute(&joined).unwrap_or(joined));
    }
    verbatim(&joined.components().collect::<PathBuf>())
}

/// A path for showing (or for Explorer, which does not take the verbatim form): without `\\?\`.
pub fn shown(p: &Path) -> String {
    let s = p.display().to_string();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else {
        s.strip_prefix(r"\\?\").map(String::from).unwrap_or(s)
    }
}

/// A folder in Explorer (or a file shown selected in its folder, with `select`).
pub fn reveal(path: &Path, select: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    let arg = explorer_arg(path, select)?;
    explorer_command()?.raw_arg(arg).spawn().map(|_| ()).map_err(|e| format!("Could not open Explorer: {e}"))
}

/// Explorer by its full path (`<Windows>\explorer.exe`), started in System32. Every program the
/// app starts goes by its full path: a bare "explorer.exe" is looked for in this exe's own folder
/// (and the current one) first, Rust's std as CreateProcess, so on a stick or in the per-user
/// install folder anyone's file of that name would run. Started in System32, the child neither
/// searches nor holds the exe's folder.
pub fn explorer_command() -> Result<std::process::Command, String> {
    let win = windows_dir(false).ok_or("Could not open Explorer: the Windows folder is not known")?;
    let sys = windows_dir(true).ok_or("Could not open Explorer: System32 is not known")?;
    let mut c = std::process::Command::new(win.join("explorer.exe"));
    c.current_dir(sys);
    Ok(c)
}

/// Windows' own folder (`GetSystemWindowsDirectoryW`) or System32 (`GetSystemDirectoryW`), as
/// Windows names them: never from the environment, never relative.
pub fn windows_dir(system: bool) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetSystemWindowsDirectoryW};
    let mut buf = [0u16; 1024];
    // SAFETY: a buffer and its length in units.
    let n = unsafe { if system { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } else { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } } as usize;
    (n > 0 && n < buf.len()).then(|| PathBuf::from(std::ffi::OsString::from_wide(&buf[..n]))).filter(|p| p.is_absolute())
}

/// Explorer's argument for a path, built from its exact UTF-16 units (a name with a lone
/// surrogate stays that name), without `\\?\`, in quotes, after `/select,` when selecting.
/// What Explorer cannot take is refused up front: a name ending in a dot or a
/// space (it would show another file), and a path of 260 units or more unless its 8.3 form
/// is shorter.
pub fn explorer_arg(path: &Path, select: bool) -> Result<std::ffi::OsString, String> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    // Every part, not only the last: `C:\dl\end.\x.exe` would be read as
    // `C:\dl\end\x.exe`.
    for part in path.components() {
        if let std::path::Component::Normal(p) = part {
            let p = p.to_string_lossy();
            if p.ends_with(['.', ' ']) {
                let what = if *p == *name { "its name ends" } else { "a folder on its path ends" };
                return Err(format!("Explorer cannot show {}: {what} in a dot or a space", crate::minisign::clean(&name, 120)));
            }
        }
    }
    let plain = |units: &[u16]| -> Vec<u16> {
        let s: Vec<u16> = units.to_vec();
        let unc: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
        let pre: Vec<u16> = r"\\?\".encode_utf16().collect();
        if s.starts_with(&unc) {
            r"\\".encode_utf16().chain(s[unc.len()..].iter().copied()).collect()
        } else if s.starts_with(&pre) {
            s[pre.len()..].to_vec()
        } else {
            s
        }
    };
    let mut units = plain(&path.as_os_str().encode_wide().collect::<Vec<u16>>());
    if units.len() >= 260 {
        units = short_name(&verbatim(path)).map(|s| plain(&s)).filter(|s| s.len() < 260).ok_or_else(|| format!("Explorer cannot show {}: its path is too long", crate::minisign::clean(&name, 120)))?;
    }
    let mut arg: Vec<u16> = if select { "/select,\"".encode_utf16().collect() } else { "\"".encode_utf16().collect() };
    arg.extend(units);
    arg.push(u16::from(b'"'));
    Ok(std::ffi::OsString::from_wide(&arg))
}

/// The 8.3 form of a path (`GetShortPathNameW`), as units; None when there is none.
fn short_name(p: &Path) -> Option<Vec<u16>> {
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
    let w = wide_path(p);
    // SAFETY: `w` is a NUL-terminated wide path. No buffer is passed: the call only says the size.
    let n = unsafe { GetShortPathNameW(w.as_ptr(), std::ptr::null_mut(), 0) };
    if n == 0 {
        return None;
    }
    let mut buf = vec![0u16; n as usize];
    // SAFETY: `buf` holds `n` units, and `n` is passed as its length.
    let got = unsafe { GetShortPathNameW(w.as_ptr(), buf.as_mut_ptr(), n) };
    (got > 0 && got < n).then(|| buf[..got as usize].to_vec())
}

/// ShellExecuteEx with the shell's own error dialogs suppressed: a failure comes back as an
/// error here, it never parks a modal box on the UI.
fn shell_open(target: &str) -> Result<(), String> {
    use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx};
    use windows_sys::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SHELLEXECUTEINFOW, ShellExecuteExW};
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let file = wide(target);
    // SAFETY: `info` is zeroed with its cbSize set, and the NUL-terminated `file` it points at
    // lives through the call. CoInitializeEx only sets up COM for this thread, or leaves it as it is.
    unsafe {
        CoInitializeEx(std::ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
        info.lpFile = file.as_ptr();
        info.nShow = SW_SHOWNORMAL;
        if ShellExecuteExW(&mut info) == 0 {
            return Err(format!("Could not open {target}: {}", std::io::Error::last_os_error()));
        }
    }
    Ok(())
}

/// Text onto the clipboard (reports, paths, messages the window cannot let the user select).
pub fn copy_text(text: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
    let w = wide(&clipboard_text(text));
    let fail = |what: &str| format!("Could not copy ({what}): {}", std::io::Error::last_os_error());
    // SAFETY: the clipboard is used only while it is open, and closed once. The memory block is
    // `w.len() * 2` bytes, so copying `w.len()` units stays inside it, and it is written only
    // while locked. It is freed here only when the clipboard did not take it.
    unsafe {
        // Another program (a clipboard manager) may hold it for a moment: a few short tries.
        let mut open = OpenClipboard(std::ptr::null_mut()) != 0;
        for _ in 0..4 {
            if open {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
            open = OpenClipboard(std::ptr::null_mut()) != 0;
        }
        if !open {
            return Err(fail("the clipboard is busy"));
        }
        let put = (|| {
            if EmptyClipboard() == 0 {
                return Err(fail("empty"));
            }
            let h = GlobalAlloc(GMEM_MOVEABLE, w.len() * 2);
            if h.is_null() {
                return Err(fail("memory"));
            }
            let p = GlobalLock(h) as *mut u16;
            if p.is_null() {
                let e = fail("memory"); // before GlobalFree, which may overwrite the last error
                GlobalFree(h);
                return Err(e);
            }
            std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len());
            GlobalUnlock(h);
            // The clipboard owns the memory once this succeeds; only a failure leaves it ours.
            if SetClipboardData(CF_UNICODETEXT as u32, h).is_null() {
                let e = fail("set");
                GlobalFree(h);
                return Err(e);
            }
            Ok(())
        })();
        CloseClipboard();
        put
    }
}

/// The clipboard's text, read only when the user asks for it (Paste, Ctrl+V). None when it
/// holds no text or is busy.
pub fn paste_text() -> Option<String> {
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard};
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
    // SAFETY: the clipboard is read only while it is open, and closed once. Its data is read only
    // while locked, and the read stops at the terminator or at the block's size, whichever comes
    // first.
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT as u32) == 0 {
            return None;
        }
        let mut open = OpenClipboard(std::ptr::null_mut()) != 0;
        for _ in 0..4 {
            if open {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(15));
            open = OpenClipboard(std::ptr::null_mut()) != 0;
        }
        if !open {
            return None;
        }
        let out = (|| {
            let h = GetClipboardData(CF_UNICODETEXT as u32);
            if h.is_null() {
                return None;
            }
            let p = GlobalLock(h) as *const u16;
            if p.is_null() {
                return None;
            }
            // Up to the terminator, never past the block (a malformed one may have none).
            let max = GlobalSize(h) / 2;
            let len = (0..max).take_while(|&i| *p.add(i) != 0).count();
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
            GlobalUnlock(h);
            Some(s)
        })();
        CloseClipboard();
        out
    }
}

/// Text for the command line's `--check`: to standard output when it is redirected (a pipe, a
/// file), else to the console VibeVerify was started from (a windowed exe has none of its own,
/// so it attaches to its parent's). Nothing happens when there is neither.
pub fn console_write(text: &str) {
    console_to(windows_sys::Win32::System::Console::STD_OUTPUT_HANDLE, text);
}

/// `console_write` for a remark beside the answer: to standard error when that is redirected, else
/// to the same console.
pub fn console_error(text: &str) {
    console_to(windows_sys::Win32::System::Console::STD_ERROR_HANDLE, text);
}

fn console_to(which: windows_sys::Win32::System::Console::STD_HANDLE, text: &str) {
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_WRITE, FILE_TYPE_CHAR, GetFileType, OPEN_EXISTING};
    use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole, FreeConsole, GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE, SetStdHandle, WriteConsoleW};
    // SAFETY: the standard handle is checked before use and only borrowed (ManuallyDrop: it is never
    // closed). The console handle is checked before use and closed once. `w` is passed with its
    // length, and `n` receives the count written. The standard handles put back are the process's
    // own, read just before.
    unsafe {
        let out = GetStdHandle(which);
        let usable = !out.is_null() && out != INVALID_HANDLE_VALUE;
        if usable && GetFileType(out) != FILE_TYPE_CHAR {
            use std::io::Write;
            use std::os::windows::io::FromRawHandle;
            // Borrowed, never closed: it is the process's own standard handle.
            let mut f = std::mem::ManuallyDrop::new(std::fs::File::from_raw_handle(out));
            let _ = f.write_all(text.as_bytes());
            return;
        }
        // Attaching can put the console in place of a standard handle that is redirected (cmd's
        // `> file` or a pipe), and the next write would go there instead: so the console is let go
        // again after the text, and the handles are put back.
        let before = [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE].map(|h| (h, GetStdHandle(h)));
        if !usable && AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            return;
        }
        let con = CreateFileW(wide("CONOUT$").as_ptr(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut());
        if !con.is_null() && con != INVALID_HANDLE_VALUE {
            // A line first: the prompt is already back (Windows does not wait for a windowed exe).
            let w: Vec<u16> = format!("\r\n{}", text.replace("\r\n", "\n").replace('\n', "\r\n")).encode_utf16().collect();
            let mut n = 0u32;
            WriteConsoleW(con, w.as_ptr().cast(), w.len() as u32, &mut n, std::ptr::null());
            windows_sys::Win32::Foundation::CloseHandle(con);
        }
        if !usable {
            FreeConsole();
            for (which, handle) in before {
                SetStdHandle(which, handle);
            }
        }
    }
}

/// Which file a handle reads: the volume's serial number and the file's id on it (FILE_ID_INFO;
/// on a file system without it, FAT on an older Windows, the 64-bit index and 32-bit serial).
/// Two paths, or a path now and a handle opened before, are the same file only when these agree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileId {
    volume: u64,
    id: u128,
}

impl FileId {
    /// The file's id on its volume as 16 bytes, the form the command line's guard reports a file's
    /// identity in (FILE_ID_128; a 64-bit index fills the first eight), so the two can be compared.
    pub fn id_bytes(&self) -> [u8; 16] {
        self.id.to_le_bytes()
    }
}

/// The id of the file `f` reads. None when Windows cannot say or says zero: unknown, never "the
/// same file".
pub fn file_id(f: &std::fs::File) -> Option<FileId> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO, FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx};
    let h = f.as_raw_handle();
    // SAFETY: FILE_ID_INFO is plain data, for which all zero bytes are a valid value.
    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: `h` is the borrowed file's open handle, and the struct's own size is passed.
    let got = unsafe { GetFileInformationByHandleEx(h, FileIdInfo, (&mut info as *mut FILE_ID_INFO).cast(), std::mem::size_of::<FILE_ID_INFO>() as u32) } != 0;
    let id = if got {
        FileId { volume: info.VolumeSerialNumber, id: u128::from_le_bytes(info.FileId.Identifier) }
    } else {
        // SAFETY: plain data, as above.
        let mut b: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `h` is the open handle, and `b` is the struct this call fills.
        if unsafe { GetFileInformationByHandle(h, &mut b) } == 0 {
            return None;
        }
        FileId { volume: u64::from(b.dwVolumeSerialNumber), id: (u128::from(b.nFileIndexHigh) << 32) | u128::from(b.nFileIndexLow) }
    };
    (id.volume != 0 && id.id != 0).then_some(id)
}

/// The file `path` names now, opened for its attributes only (sharing everything, so a download
/// in progress does not mind), and its id. `Err` when it cannot be opened (gone included).
pub fn file_id_of(path: &Path) -> std::io::Result<(std::fs::File, Option<FileId>)> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    let f = std::fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).open(path)?;
    let id = file_id(&f);
    Ok((f, id))
}

/// An error that says the name is not there: no such file, or a name that cannot exist here
/// (too long). Anything else (access denied, in use, a share's hiccup, a provider that answers
/// "not supported") leaves it unknown: it may well be there.
pub fn absent(e: &std::io::Error) -> bool {
    use std::io::ErrorKind::*;
    match e.raw_os_error() {
        // A drive or share that does not answer (Rust calls these NotFound too): unknown.
        Some(15 | 53 | 67) => false,
        _ => matches!(e.kind(), NotFound | InvalidFilename | NotADirectory),
    }
}

/// Whether a folder is case-sensitive (FileCaseSensitiveInfo: a folder WSL or `fsutil` made so),
/// where two files may differ only in case. False when it is not, or cannot be told (no such
/// folder, a file system without the flag): Windows' usual case-blind names.
pub fn case_sensitive(dir: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FILE_CASE_SENSITIVE_INFO, FileCaseSensitiveInfo, GetFileInformationByHandleEx};
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    let Ok(f) = std::fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(dir) else { return false };
    let mut info = FILE_CASE_SENSITIVE_INFO::default();
    // SAFETY: the folder's own open handle and a struct of the size given.
    let ok = unsafe { GetFileInformationByHandleEx(f.as_raw_handle() as _, FileCaseSensitiveInfo, (&mut info as *mut FILE_CASE_SENSITIVE_INFO).cast(), std::mem::size_of::<FILE_CASE_SENSITIVE_INFO>() as u32) } != 0;
    ok && info.Flags & 1 != 0
}

/// Whether the drive `path` is on keeps alternate data streams (FILE_NAMED_STREAMS), where a
/// download mark lives: NTFS and ReFS do, FAT, exFAT and some shares do not. None
/// when the file cannot be opened or the drive does not say.
pub fn keeps_streams(path: &Path) -> Option<bool> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;
    const FILE_NAMED_STREAMS: u32 = 0x0004_0000;
    let (f, _) = file_id_of(path).ok()?;
    let mut flags = 0u32;
    // SAFETY: the file's own open handle; every out pointer but the flags is null (not asked).
    let ok = unsafe { GetVolumeInformationByHandleW(f.as_raw_handle() as _, std::ptr::null_mut(), 0, std::ptr::null_mut(), std::ptr::null_mut(), &mut flags, std::ptr::null_mut(), 0) } != 0;
    ok.then_some(flags & FILE_NAMED_STREAMS != 0)
}

/// `absent` for an alternate data stream (the Mark of the Web): a volume without streams (FAT,
/// some shares) answers ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED or ERROR_INVALID_PARAMETER,
/// which means "no stream here". Only for streams: for a file those answers are
/// unknown.
pub fn stream_absent(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(1 | 50 | 87)) || absent(e)
}

/// `path` is not there and its folder answers: the only "not there" a write may act on.
/// Any other error is unknown.
pub fn gone(e: &std::io::Error, path: &Path) -> bool {
    e.kind() == std::io::ErrorKind::NotFound && absent(e) && path.parent().is_some_and(|d| std::fs::metadata(d).is_ok_and(|m| m.is_dir()))
}

/// A look at a file that may be beside another: `Ok(None)` when it is not there (or not a
/// file), `Err(why)` when it is or may be but cannot be read now: unknown, never "none".
pub fn look(p: &Path) -> Result<Option<std::fs::Metadata>, String> {
    match std::fs::metadata(p) {
        Ok(m) => Ok(m.is_file().then_some(m)),
        Err(e) if absent(&e) => Ok(None),
        Err(e) => Err(io_words(&e)),
    }
}

/// An OS error in its own words, without Rust's "(os error 2)" tail.
pub fn io_words(e: &std::io::Error) -> String {
    let s = e.to_string();
    let s = match s.rfind(" (os error ") {
        Some(i) => s[..i].to_string(),
        None => s,
    };
    s.trim_end_matches('.').to_string()
}

/// Windows text on the clipboard ends its lines with CRLF (Notepad and others expect it).
pub fn clipboard_text(text: &str) -> String {
    text.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// Windows' app mode (Settings > Personalization > Colors), dark when it cannot be read.
pub fn system_dark() -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
    let key = wide("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize");
    let value = wide("AppsUseLightTheme");
    let mut data: u32 = 1;
    let mut size = std::mem::size_of::<u32>() as u32;
    // SAFETY: `key` and `value` are NUL-terminated wide strings. `data` is a u32 and `size` says
    // so, and RRF_RT_REG_DWORD lets only a DWORD through.
    let r = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), value.as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), (&mut data as *mut u32).cast(), &mut size)
    };
    r != 0 || data == 0
}

/// A rectangle in physical pixels, edges as Win32's RECT has them (right and bottom exclusive).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Px {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

/// Where a window's visible frame goes so it fits the monitor's work area: a side
/// longer than the area's shrinks to it, then the frame moves inside the area (left and top edges
/// first). None when it already fits. The window's minimum size still wins: Windows keeps it
/// (WM_GETMINMAXINFO), so a window whose minimum is bigger than the area ends up at its minimum.
pub fn fit_frame(frame: Px, work: Px) -> Option<Px> {
    let w = (frame.right - frame.left).min(work.right - work.left);
    let h = (frame.bottom - frame.top).min(work.bottom - work.top);
    let left = frame.left.min(work.right - w).max(work.left);
    let top = frame.top.min(work.bottom - h).max(work.top);
    let fitted = Px { left, top, right: left + w, bottom: top + h };
    (fitted != frame).then_some(fitted)
}

/// Where a maximized window's restore rectangle goes, so that it comes back fitted
/// when the user restores it. That rectangle is in workspace coordinates (GetWindowPlacement),
/// which count from the primary monitor's work area; `work` (the window's monitor) and `primary`
/// are work areas in screen coordinates. None when it already fits.
pub fn fit_restored(normal: Px, work: Px, primary: Px) -> Option<Px> {
    let (dx, dy) = (primary.left, primary.top);
    fit_frame(normal, Px { left: work.left - dx, top: work.top - dy, right: work.right - dx, bottom: work.bottom - dy })
}

/// Fit a window that has just opened into its monitor's work area (`fit_frame`):
/// the window opens at its preferred size, sized for a big screen at 100 %, which on a 1080p
/// laptop at 150 % runs past the taskbar and puts the toasts and the status line out of sight.
/// All in physical pixels (the process is per-monitor DPI aware, so no scaling): the work area of
/// the monitor the window is on, and its visible frame (DWM's, without the invisible resize
/// borders, which go back on around it). A window started maximized gets its restore rectangle
/// fitted instead. None while the window is not on screen yet or minimized (try
/// again on a later event: the restore); else whether it changed.
pub fn fit_to_work_area(hwnd: isize) -> Option<bool> {
    use windows_sys::Win32::Foundation::{POINT, RECT};
    use windows_sys::Win32::Graphics::Dwm::{DWMWA_EXTENDED_FRAME_BOUNDS, DwmGetWindowAttribute};
    use windows_sys::Win32::Graphics::Gdi::{GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITOR_DEFAULTTOPRIMARY, MONITORINFO, MonitorFromPoint, MonitorFromWindow};
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetWindowPlacement, GetWindowRect, IsIconic, IsWindowVisible, IsZoomed, SWP_NOACTIVATE, SWP_NOZORDER, SetWindowPlacement, SetWindowPos, WINDOWPLACEMENT};
    let hwnd = hwnd as windows_sys::Win32::Foundation::HWND;
    let px = |r: RECT| Px { left: r.left, top: r.top, right: r.right, bottom: r.bottom };
    // SAFETY: plain Win32 calls on the app's own window handle, each with a struct of its own
    // size; a call that fails leaves the window as it is.
    unsafe {
        if IsWindowVisible(hwnd) == 0 || IsIconic(hwnd) != 0 {
            return None;
        }
        let mut mi: MONITORINFO = std::mem::zeroed();
        mi.cbSize = size_of::<MONITORINFO>() as u32;
        if GetMonitorInfoW(MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mut mi) == 0 {
            return Some(false);
        }
        if IsZoomed(hwnd) != 0 {
            // The restore rectangle includes the invisible borders: the visible frame lands a few
            // pixels inside the area, which is fine.
            let mut wp: WINDOWPLACEMENT = std::mem::zeroed();
            wp.length = size_of::<WINDOWPLACEMENT>() as u32;
            let mut primary: MONITORINFO = std::mem::zeroed();
            primary.cbSize = size_of::<MONITORINFO>() as u32;
            if GetWindowPlacement(hwnd, &mut wp) == 0 || GetMonitorInfoW(MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY), &mut primary) == 0 {
                return Some(false);
            }
            let Some(to) = fit_restored(px(wp.rcNormalPosition), px(mi.rcWork), px(primary.rcWork)) else { return Some(false) };
            wp.rcNormalPosition = RECT { left: to.left, top: to.top, right: to.right, bottom: to.bottom };
            return Some(SetWindowPlacement(hwnd, &wp) != 0);
        }
        let mut outer: RECT = std::mem::zeroed();
        if GetWindowRect(hwnd, &mut outer) == 0 {
            return Some(false);
        }
        let mut seen = outer;
        if DwmGetWindowAttribute(hwnd, DWMWA_EXTENDED_FRAME_BOUNDS as u32, (&mut seen as *mut RECT).cast(), size_of::<RECT>() as u32) != 0 {
            seen = outer;
        }
        let Some(to) = fit_frame(px(seen), px(mi.rcWork)) else { return Some(false) };
        let (l, t, r, b) = (seen.left - outer.left, seen.top - outer.top, outer.right - seen.right, outer.bottom - seen.bottom);
        Some(SetWindowPos(hwnd, std::ptr::null_mut(), to.left - l, to.top - t, to.right - to.left + l + r, to.bottom - to.top + t + b, SWP_NOZORDER | SWP_NOACTIVATE) != 0)
    }
}
