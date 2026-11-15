//! Whether Windows trusts a file's code signature (exe, dll, msi, cab, ps1, cat, msix...):
//! `WinVerifyTrust` with the generic Authenticode policy, no UI, revocation from the cache only
//! (no network: it works offline and tells no certificate authority what is being checked).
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
unsafe fn signer_name(state: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    use windows_sys::Win32::Security::Cryptography::{CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW};
    use windows_sys::Win32::Security::WinTrust::{WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData};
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
unsafe fn trust(mut data: windows_sys::Win32::Security::WinTrust::WINTRUST_DATA) -> (u32, Option<String>) {
    use windows_sys::Win32::Security::WinTrust::*;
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

/// A portable executable (exe, dll, sys...): "MZ" at the start.
fn is_pe(file: &std::fs::File) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = file;
    let mut b = [0u8; 2];
    let ok = f.seek(SeekFrom::Start(0)).is_ok() && f.read_exact(&mut b).is_ok() && &b == b"MZ";
    let _ = f.seek(SeekFrom::Start(0));
    ok
}

/// The catalog check for a file that carries no signature of its own.
unsafe fn catalog(path: &Path, file: &std::fs::File) -> Option<(u32, Option<String>)> {
    use windows_sys::Win32::Security::Cryptography::Catalog::*;
    use windows_sys::Win32::Security::WinTrust::*;
    let handle = file.as_raw_handle();
    // SHA-256 catalogs first, then the older SHA-1 ones.
    for alg in [windows_sys::core::w!("SHA256"), windows_sys::core::w!("SHA1")] {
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
/// (WINTRUST_FILE_INFO's `hFile`, the catalog's `hMemberFile`; the MSI SIP by path, which the
/// handle holds still, see `open_held`), and the answer holds only when that handle's file is
/// still the one `path` names, its size and time unchanged (R2-VER-1): else it is an error and
/// no file is named.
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

/// The handle Windows checks through, opened without FILE_SHARE_DELETE (R3-VER-1): while it is
/// open nothing can be renamed over the name, nor the file renamed away, so a SIP that reads by
/// path (the MSI one: the signature from the path, the digest from the handle) sees the same file
/// as the handle. Reading and writing stay shared (a download still open can be looked at; a
/// write changes the size or time, which `still_the_one` sees). When another program already holds
/// the file with delete access the open is refused: a portable executable is then opened shared
/// (its SIP and the catalog lookup read through the handle only, which the tie covers); any other
/// kind gets no answer, it is in use.
fn open_held(path: &Path) -> Result<std::fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    let words = |e: std::io::Error| crate::host::io_words(&e);
    match std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE).open(path) {
        Ok(f) => Ok(f),
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
            let f = crate::hash::open(path).map_err(words)?;
            if is_pe(&f) { Ok(f) } else { Err(IN_USE.into()) }
        }
        Err(e) => Err(words(e)),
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
    let (code, signer) = unsafe { trust(data) };
    if code == TRUST_E_NOSIGNATURE
        && is_pe(file)
        && let Some((c, s)) = unsafe { catalog(path, file) }
    {
        return classify(c, s, true);
    }
    classify(code, signer, false)
}
