//! Whether Windows trusts a file's code signature (exe, dll, msi, cab, ps1, cat, msix...):
//! `WinVerifyTrust` with the generic Authenticode policy, no UI, revocation lists and missing
//! certificates from the cache only (it works offline and tells no certificate authority what is
//! being checked). Windows' own automatic root-certificate update is not switched off for this
//! call and may contact Windows Update. The README says so.
//! Windows' own files carry no signature of their own but are listed in a signed catalog: those
//! are looked up in the system's catalogs (portable executables only; the lookup hashes the whole
//! file). The signer's name comes from the certificate that signed it.
//!
//! Blocking (a catalog lookup or a big file takes a while): call it off the UI thread.

use std::os::windows::io::AsRawHandle;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Signed and trusted. `catalog`: through a system catalog (Windows' own files).
    Signed { signer: String, catalog: bool, note: Option<String> },
    /// A kind of file that carries signatures, without one.
    NotSigned,
    /// A kind of file Windows does not sign (a zip, an iso, a text).
    NotSignable,
    /// Signed, but the signature fails: changed since signing, revoked, blocked, damaged.
    Invalid { signer: Option<String>, why: String },
    /// Signed and intact, but Windows does not vouch for the signer: a self-signed or unknown
    /// authority, a certificate that had expired (no timestamp). A warning, not a failure: the
    /// bytes are what was signed.
    Untrusted { signer: Option<String>, why: String },
    /// It could not be checked (the file could not be opened).
    Error(String),
}

// WinVerifyTrust's answers (HRESULTs as u32).
const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
const TRUST_E_SUBJECT_FORM_UNKNOWN: u32 = 0x800B_0003;
const TRUST_E_PROVIDER_UNKNOWN: u32 = 0x800B_0001;
const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
const TRUST_E_EXPLICIT_DISTRUST: u32 = 0x800B_0111;
const TRUST_E_SUBJECT_NOT_TRUSTED: u32 = 0x800B_0004;
const TRUST_E_NO_SIGNER_CERT: u32 = 0x8009_6002;
const TRUST_E_CERT_SIGNATURE: u32 = 0x8009_6004;
const TRUST_E_TIME_STAMP: u32 = 0x8009_6005;
const CERT_E_EXPIRED: u32 = 0x800B_0101;
const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;
const CERT_E_CHAINING: u32 = 0x800B_010A;
const CERT_E_REVOKED: u32 = 0x800B_010C;
const CERT_E_UNTRUSTEDTESTROOT: u32 = 0x800B_010D;
const CERT_E_WRONG_USAGE: u32 = 0x800B_0110;
const CRYPT_E_SECURITY_SETTINGS: u32 = 0x8009_2026;
const CRYPT_E_FILE_ERROR: u32 = 0x8009_2003;
const CRYPT_E_NO_REVOCATION_CHECK: u32 = 0x8009_2012;
const CRYPT_E_REVOCATION_OFFLINE: u32 = 0x8009_2013;
const CRYPT_E_REVOKED: u32 = 0x8009_2010;

/// What a WinVerifyTrust answer means for the window. Pure, so every code is tested.
pub fn classify(code: u32, signer: Option<String>, catalog: bool) -> Verdict {
    let invalid = |why: &str| Verdict::Invalid { signer: signer.clone(), why: why.into() };
    let untrusted = |why: &str| Verdict::Untrusted { signer: signer.clone(), why: why.into() };
    match code {
        0 => Verdict::Signed { signer: signer.unwrap_or_else(|| "an unnamed publisher".into()), catalog, note: None },
        // Revocation could not be looked up without the network: the signature itself is good.
        CRYPT_E_NO_REVOCATION_CHECK | CRYPT_E_REVOCATION_OFFLINE => Verdict::Signed {
            signer: signer.unwrap_or_else(|| "an unnamed publisher".into()),
            catalog,
            note: Some("revocation not checked (it is only looked up in Windows' cache)".into()),
        },
        TRUST_E_NOSIGNATURE => Verdict::NotSigned,
        TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => Verdict::NotSignable,
        TRUST_E_BAD_DIGEST => invalid("the file was changed after it was signed"),
        TRUST_E_EXPLICIT_DISTRUST => invalid("the certificate is blocked on this computer"),
        CERT_E_REVOKED | CRYPT_E_REVOKED => invalid("the certificate was revoked"),
        CERT_E_EXPIRED => untrusted("the certificate has expired and the signature carries no timestamp"),
        CERT_E_UNTRUSTEDROOT | CERT_E_UNTRUSTEDTESTROOT => untrusted("Windows does not trust the certificate (self-signed or unknown authority)"),
        CERT_E_CHAINING => untrusted("the certificate does not chain to an authority Windows trusts"),
        CERT_E_WRONG_USAGE => invalid("the certificate is not one for signing code"),
        TRUST_E_SUBJECT_NOT_TRUSTED => invalid("Windows does not trust it"),
        TRUST_E_NO_SIGNER_CERT | TRUST_E_CERT_SIGNATURE => invalid("the signature is damaged"),
        TRUST_E_TIME_STAMP => invalid("its timestamp does not check out"),
        CRYPT_E_SECURITY_SETTINGS => invalid("this computer's policy does not allow it"),
        CRYPT_E_FILE_ERROR => Verdict::Error("Windows could not read the file to check it".into()),
        other => invalid(&format!("Windows refused it (code {other:#010X})")),
    }
}

fn clean(s: &str) -> String {
    crate::minisign::clean(s.trim(), 120)
}

/// The signer's display name from a verified trust state.
///
/// # Safety
/// `state` must be null or the state handle of a WinVerifyTrust verify call not yet closed.
unsafe fn signer_name(state: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    use windows_sys::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
    use windows_sys::Win32::Security::WinTrust::{WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData};
    // SAFETY: `state` is open (the caller's promise), so the provider data and signer it leads to
    // live until it is closed. Every pointer is checked for null before it is followed, the chain
    // only when it has at least one element. The name is written into `buf` with its length passed.
    unsafe {
        if state.is_null() {
            return None;
        }
        let prov = WTHelperProvDataFromStateData(state);
        if prov.is_null() {
            return None;
        }
        let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
        if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
            return None;
        }
        let cert = (*(*sgnr).pasCertChain).pCert;
        if cert.is_null() {
            return None;
        }
        let mut buf = [0u16; 512];
        let n = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, std::ptr::null(), buf.as_mut_ptr(), buf.len() as u32);
        if n <= 1 {
            return None;
        }
        let s = clean(&String::from_utf16_lossy(&buf[..n as usize - 1]));
        (!s.is_empty()).then_some(s)
    }
}

/// One WinVerifyTrust call (verify, read the signer, close). `data` has its union filled in.
///
/// # Safety
/// The structure `data`'s union points at, and every string and handle in it, must stay valid
/// for the call.
unsafe fn trust(mut data: windows_sys::Win32::Security::WinTrust::WINTRUST_DATA) -> (u32, Option<String>) {
    use windows_sys::Win32::Security::WinTrust::*;
    // SAFETY: `data` has its size set here and its union filled by the caller, valid for the call
    // (the caller's promise). The state the verify call opens is read once for the signer and
    // then closed with the same `data`, so it is closed exactly once.
    unsafe {
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
        data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT;
        data.dwStateAction = WTD_STATEACTION_VERIFY;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let code = WinVerifyTrust(std::ptr::null_mut(), &mut action, (&mut data as *mut WINTRUST_DATA).cast()) as u32;
        let signer = signer_name(data.hWVTStateData);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(std::ptr::null_mut(), &mut action, (&mut data as *mut WINTRUST_DATA).cast());
        (code, signer)
    }
}

/// The furthest a PE header may start (the u32 at 0x3C): real ones sit within the first few
/// hundred bytes; anything past this is no program file.
const PE_OFFSET_CAP: u64 = 64 * 1024;

/// A portable executable (exe, dll, sys...): "MZ" at the start AND "PE\0\0" at the offset the
/// little-endian u32 at 0x3C names (VERIFY3-N-6: Windows reads a file with "MZ" alone, an MSI so
/// named, by path, so it must be held by name). A short file, an offset past the file or past
/// `PE_OFFSET_CAP`, or a read error: no portable executable (its name is then held).
pub fn is_pe(file: &std::fs::File) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = file;
    let mut check = || -> std::io::Result<bool> {
        let len = f.metadata()?.len();
        let mut head = [0u8; 0x40];
        f.seek(SeekFrom::Start(0))?;
        f.read_exact(&mut head)?;
        if &head[..2] != b"MZ" {
            return Ok(false);
        }
        let at = u64::from(u32::from_le_bytes([head[0x3C], head[0x3D], head[0x3E], head[0x3F]]));
        if !(0x40..=PE_OFFSET_CAP).contains(&at) || at.saturating_add(4) > len {
            return Ok(false);
        }
        let mut sig = [0u8; 4];
        f.seek(SeekFrom::Start(at))?;
        f.read_exact(&mut sig)?;
        Ok(&sig == b"PE\0\0")
    };
    let ok = check().unwrap_or(false);
    let _ = f.seek(SeekFrom::Start(0));
    ok
}

/// The catalog check for a file that carries no signature of its own.
///
/// # Safety
/// `file` must be open for reading for the whole call (it is borrowed, so it is).
unsafe fn catalog(path: &Path, file: &std::fs::File) -> Option<(u32, Option<String>)> {
    use windows_sys::Win32::Security::Cryptography::Catalog::*;
    use windows_sys::Win32::Security::WinTrust::*;
    let handle = file.as_raw_handle();
    // SHA-256 catalogs first, then the older SHA-1 ones.
    for alg in [windows_sys::core::w!("SHA256"), windows_sys::core::w!("SHA1")] {
        // SAFETY: `handle` is the borrowed file's, open for the call. The first hash call asks
        // only for the size and the second writes into a buffer of that size. `ci` has its cbStruct
        // set. `tag`, `member`, `hash` and `ci` outlive the `trust` call that points at them. The
        // catalog context and the admin context are each released once, on every path.
        unsafe {
            let mut admin: isize = 0;
            if CryptCATAdminAcquireContext2(&mut admin, std::ptr::null(), alg, std::ptr::null(), 0) == 0 {
                continue;
            }
            let mut len = 0u32;
            CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, std::ptr::null_mut(), 0);
            let mut hash = vec![0u8; len as usize];
            if len == 0 || CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, hash.as_mut_ptr(), 0) == 0 {
                CryptCATAdminReleaseContext(admin, 0);
                continue;
            }
            let info = CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, std::ptr::null_mut());
            if info == 0 {
                CryptCATAdminReleaseContext(admin, 0);
                continue;
            }
            let mut ci = CATALOG_INFO { cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32, wszCatalogFile: [0; 260] };
            let result = if CryptCATCatalogInfoFromContext(info, &mut ci, 0) != 0 {
                let tag: Vec<u16> = crate::hash::hex(&hash).to_ascii_uppercase().encode_utf16().chain(std::iter::once(0)).collect();
                let member = crate::host::wide_path(path);
                let mut cat = WINTRUST_CATALOG_INFO {
                    cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    pcwszCatalogFilePath: ci.wszCatalogFile.as_ptr(),
                    pcwszMemberTag: tag.as_ptr(),
                    pcwszMemberFilePath: member.as_ptr(),
                    hMemberFile: handle,
                    pbCalculatedFileHash: hash.as_mut_ptr(),
                    cbCalculatedFileHash: len,
                    hCatAdmin: admin,
                    ..Default::default()
                };
                let mut data = WINTRUST_DATA { dwUnionChoice: WTD_CHOICE_CATALOG, ..Default::default() };
                data.Anonymous.pCatalog = &mut cat;
                Some(trust(data))
            } else {
                None
            };
            CryptCATAdminReleaseCatalogContext(admin, info, 0);
            CryptCATAdminReleaseContext(admin, 0);
            if result.is_some() {
                return result;
            }
        }
    }
    None
}

/// Check `path`'s code signature, and say which revision of which file the answer is for (its
/// size, time and id: SOL-VERIFY-1). Windows reads the file through the handle opened here
/// (WINTRUST_FILE_INFO's `hFile`, the catalog's `hMemberFile`; the MSI SIP by path too, see
/// `open_held`), and the answer holds only when that handle's file is still the one `path` names,
/// its size and time unchanged (R2-VER-1): else it is an error and no file is named. A portable
/// executable's handle shares deleting (the person can delete or rename it while it is checked);
/// every other kind is read by path, so its name is held for the check.
pub fn check(path: &Path) -> (Verdict, Option<crate::hash::FileStamp>) {
    check_then(path, || {})
}

/// `check`, with `meanwhile` run between Windows' answer and the look that ties it to the path
/// (the tests replace the file there).
fn check_then(path: &Path, meanwhile: impl FnOnce()) -> (Verdict, Option<crate::hash::FileStamp>) {
    let file = match open_held(path) {
        Ok(f) => f,
        Err(e) => return (Verdict::Error(e), None),
    };
    let before = match file.metadata() {
        Ok(m) => crate::hash::stamp(&m),
        Err(e) => return (Verdict::Error(crate::host::io_words(&e)), None),
    };
    let verdict = check_open(path, &file);
    meanwhile();
    match crate::hash::still_the_one(&file, path, before) {
        Ok(id) => (verdict, Some(crate::hash::FileStamp { bytes: before.0, modified: before.1, id })),
        Err(crate::hash::HashError::Changed) => (Verdict::Error(CHANGED.into()), None),
        Err(e) => (Verdict::Error(e.to_string()), None),
    }
}

/// The words for a file another program holds so that it cannot be held still for the check.
pub const IN_USE: &str = "the file is in use by another program; check it again once that is done (a download still running, for instance)";

/// The handle Windows checks through. Which file Windows reads depends on the kind (measured
/// 2026-11-24 by calling WinVerifyTrust with the path naming one file and the handle another,
/// `which_subjects_follow_the_handle`): a portable executable, a script (.ps1, .vbs, .js) and a
/// catalog (.cat) are read through the handle; an MSI and an MSIX package are read by PATH, the
/// handle ignored. Only the portable executable is trusted with a shared handle (the kinds Windows
/// reads by path are many and not all measured; a script that is held costs little). So:
/// - a portable executable is held shared for reading, writing AND deleting (D-Verify-1): the
///   person stays free to delete, rename or move it during a long check; the answer is for the
///   bytes of the handle, and the look after the check (`still_the_one`) ties it to the name;
/// - every other kind (an MSI or MSIX installer, a script, anything else) is held as before
///   (R3-VER-1): opened again by path sharing reading and
///   writing only, the same file as the first handle (by id), so nothing can be renamed over the
///   name, nor the file renamed away or deleted, while Windows reads it by that name. Another file
///   swapped in under the name and back during the check (a validly signed MSI vouching for an
///   unsigned one) is impossible. A program that already holds such a file with delete access
///   makes it "in use".
///
/// A sharing violation (another program holds the file without sharing reading or writing, or
/// with delete access for a kind that is held) is in use.
fn open_held(path: &Path) -> Result<std::fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const FILE_SHARE_DELETE: u32 = 4;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    let open = |share: u32| match std::fs::OpenOptions::new().read(true).share_mode(share).open(path) {
        Ok(f) => Ok(f),
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Err(IN_USE.to_string()),
        Err(e) => Err(crate::host::io_words(&e)),
    };
    let shared = open(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)?;
    if is_pe(&shared) {
        return Ok(shared);
    }
    // Read by path: the name is pinned for the check, and it must still name the file looked at.
    let held = open(FILE_SHARE_READ | FILE_SHARE_WRITE)?;
    match (crate::host::file_id(&shared), crate::host::file_id(&held)) {
        (Some(a), Some(b)) if a == b => Ok(held),
        _ => Err(CHANGED.into()),
    }
}

/// `check` of a portable executable through a handle the caller opened (the command line opens it
/// through its folder's handle, never by name): Windows reads a portable executable through the
/// handle (`open_held`), so nothing is opened by its name; `path` only names it for Windows. The
/// answer holds only when the handle's size and time are the same after the check; the stamp is
/// the handle's. Any other kind is refused here: Windows would read it by path (`check` holds it).
pub fn check_handle(path: &Path, file: &std::fs::File) -> (Verdict, Option<crate::hash::FileStamp>) {
    if !is_pe(file) {
        return (Verdict::Error("not a program file: its signature is read by path".into()), None);
    }
    let stamp = |f: &std::fs::File| f.metadata().map(|m| crate::hash::stamp(&m));
    let before = match stamp(file) {
        Ok(s) => s,
        Err(e) => return (Verdict::Error(crate::host::io_words(&e)), None),
    };
    let Some(id) = crate::host::file_id(file) else { return (Verdict::Error("Windows could not say which file was read".into()), None) };
    let verdict = check_open(path, file);
    match stamp(file) {
        Ok(after) if after == before => (verdict, Some(crate::hash::FileStamp { bytes: before.0, modified: before.1, id })),
        _ => (Verdict::Error(CHANGED.into()), None),
    }
}

/// The words for a file replaced or changed while it was checked.
pub const CHANGED: &str = "the file changed while it was checked; check it again once it is complete";

fn check_open(path: &Path, file: &std::fs::File) -> Verdict {
    use windows_sys::Win32::Security::WinTrust::*;
    let wide = crate::host::wide_path(path);
    let mut info = WINTRUST_FILE_INFO { cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32, pcwszFilePath: wide.as_ptr(), hFile: file.as_raw_handle(), pgKnownSubject: std::ptr::null_mut() };
    let mut data = WINTRUST_DATA { dwUnionChoice: WTD_CHOICE_FILE, ..Default::default() };
    data.Anonymous.pFile = &mut info;
    // SAFETY: `info` and the `wide` path it points at live to the end of this function, and its
    // handle is the borrowed `file`'s, open throughout.
    let (code, signer) = unsafe { trust(data) };
    if code == TRUST_E_NOSIGNATURE
        && is_pe(file)
        // SAFETY: `file` is borrowed, so it stays open for the call.
        && let Some((c, s)) = unsafe { catalog(path, file) }
    {
        return classify(c, s, true);
    }
    classify(code, signer, false)
}
