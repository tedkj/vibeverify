//! Certificate files: what is in one (certificates, requests, private keys, a PKCS #7 or PFX
//! bundle), each certificate's chain as Windows builds it, and whether a private key belongs to
//! a certificate. Read only, offline unless the user asks: nothing is imported into a Windows
//! store, keys from a PFX live in memory only (`PKCS12_NO_PERSIST_KEY`), and the private half of
//! a key is never returned, shown or written. Blocking throughout: the window runs this on a
//! worker. The words for the window are here too (pure functions, tested with a fixed "now").

use crate::der::{self, PrivateKey, PubKey, Secret};
use crate::verdict::Tone;
use crate::x509::{self, Fields};
use windows_sys::Win32::Security::Cryptography::*;
use zeroize::Zeroizing;

/// A certificate file is read whole; anything bigger is not one.
pub const MAX_BYTES: u64 = 4 << 20;

const ENCODING: u32 = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;

/// File names the certificate view opens (case-blind).
pub fn is_cert_name(name: &std::ffi::OsStr) -> bool {
    let n = name.to_string_lossy().to_ascii_lowercase();
    [".pem", ".crt", ".cer", ".der", ".p7b", ".p7c", ".pfx", ".p12", ".csr", ".req", ".key"].iter().any(|e| n.ends_with(e) && n.len() > e.len())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Certificate,
    Request,
}

/// One link of a chain: the certificate's name, whether it came from the file, its own trust
/// bits (CERT_TRUST_*), and its signature algorithm.
#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    pub name: String,
    pub in_file: bool,
    pub errors: u32,
    pub signature_alg: String,
}

/// A chain as Windows built it, end-entity first.
#[derive(Clone, Debug, PartialEq)]
pub struct Chain {
    pub links: Vec<Link>,
    /// The whole chain's CERT_TRUST_* error bits.
    pub errors: u32,
    /// Built with Windows allowed to fetch what is missing.
    pub online: bool,
}

/// A certificate or request of the file.
#[derive(Clone, Debug)]
pub struct Entry {
    pub kind: Kind,
    pub der: Vec<u8>,
    pub fields: Result<Fields, String>,
    pub sha256: String,
    pub sha1: String,
    /// Certificates: the chain, once built (on demand: the shown one's, through `Chainer`).
    pub chain: Option<Result<Chain, String>>,
    /// Requests: whether its own signature checks out (Windows' check).
    pub signature_ok: Option<Result<bool, String>>,
}

impl Entry {
    pub fn short(&self) -> String {
        match &self.fields {
            Ok(f) => f.subject.short(),
            Err(_) => "(not read)".into(),
        }
    }
}

/// A private key found: what it is and its public half (never the private one).
#[derive(Clone, Debug)]
pub struct KeyFound {
    /// "RSA 2048 bits (PKCS #8)".
    pub what: String,
    /// Where it came from: "in the file", "from server.key".
    pub source: String,
    pub public: Result<PubKey, String>,
}

/// A PFX file's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pfx {
    No,
    /// Not open: it needs a password.
    Locked,
    WrongPassword,
    Open,
}

/// Everything read from one file.
#[derive(Clone, Debug)]
pub struct Inspected {
    /// "PEM", "DER certificate", "PKCS #7 bundle", "PFX", "PKCS #10 request", "DER private key";
    /// empty when nothing in it was read.
    pub format: &'static str,
    pub entries: Vec<Entry>,
    pub keys: Vec<KeyFound>,
    /// What was not read, and why (damaged blocks, encrypted keys, other blocks...).
    pub notes: Vec<String>,
    /// The notes about private keys that are there but were not read (encrypted, damaged): a
    /// key that was read and matches nothing may not be the only one (R-ADD-VERIFY-4).
    pub keys_not_read: Vec<String>,
    pub pfx: Pfx,
    /// The PFX was refused as "bad data", not as a wrong password: without a MAC Windows cannot
    /// tell a wrong password from damage (R-ADD-VERIFY-5).
    pub pfx_unsure: bool,
}

impl Inspected {
    fn empty() -> Inspected {
        Inspected { format: "", entries: Vec::new(), keys: Vec::new(), notes: Vec::new(), keys_not_read: Vec::new(), pfx: Pfx::No, pfx_unsure: false }
    }

    /// Nothing of a certificate file in it.
    pub fn nothing(&self) -> bool {
        self.entries.is_empty() && self.keys.is_empty() && self.pfx == Pfx::No
    }

    /// Only private keys (a key file dropped on an open certificate is matched with it).
    pub fn keys_only(&self) -> bool {
        self.entries.is_empty() && !self.keys.is_empty()
    }
}

/// The file's bytes (wiped when dropped: they may hold a private key).
pub fn read_file(path: &std::path::Path) -> Result<Zeroizing<Vec<u8>>, String> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| crate::host::io_words(&e))?;
    let len = f.metadata().map_err(|e| crate::host::io_words(&e))?.len();
    if len > MAX_BYTES {
        return Err(format!("It is too big for a certificate file ({})", crate::time::size(len)));
    }
    let mut b = Zeroizing::new(Vec::with_capacity(len as usize));
    f.take(MAX_BYTES + 1).read_to_end(&mut b).map_err(|e| crate::host::io_words(&e))?;
    if b.len() as u64 > MAX_BYTES {
        return Err("It grew too big for a certificate file while it was read".into());
    }
    Ok(b)
}

/// Read a file's bytes for what they hold. `password`: a PFX's (tried empty when None).
pub fn inspect(bytes: &[u8], password: Option<&str>) -> Inspected {
    let mut out = Inspected::empty();
    let scan = der::pem(bytes);
    if scan.armour {
        out.format = "PEM";
        let mut others: Vec<String> = Vec::new();
        for b in &scan.blocks {
            let encrypted_note = || format!("an encrypted private key ({}) was not read: VibeVerify reads unencrypted PEM keys and PFX files", b.label);
            match b.label.as_str() {
                "CERTIFICATE" | "X509 CERTIFICATE" => add_certificate(&mut out, &b.der),
                // OpenSSL's trusted form: the certificate, then its trust settings.
                "TRUSTED CERTIFICATE" => match der::read(&b.der) {
                    Ok((t, _)) => add_certificate(&mut out, t.raw),
                    Err(_) => out.notes.push("a damaged TRUSTED CERTIFICATE block was not read".into()),
                },
                "PKCS7" | "CMS" => add_bundle(&mut out, &b.der),
                "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => add_request(&mut out, &b.der),
                "ENCRYPTED PRIVATE KEY" => key_not_read(&mut out, encrypted_note()),
                "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" if b.encrypted => key_not_read(&mut out, encrypted_note()),
                "PRIVATE KEY" => add_key(&mut out, der::pkcs8(&b.der), "in the file"),
                "RSA PRIVATE KEY" => add_key(&mut out, der::pkcs1(&b.der), "in the file"),
                "EC PRIVATE KEY" => add_key(&mut out, der::sec1(&b.der), "in the file"),
                // What `openssl ecparam -genkey` writes before the key: nothing to show.
                "EC PARAMETERS" => {}
                other => others.push(other.to_string()),
            }
        }
        if !others.is_empty() {
            let n = others.len();
            others.sort();
            others.dedup();
            let list: Vec<String> = others.iter().take(4).map(|o| crate::minisign::clean(o, 40)).collect();
            out.notes.push(format!("{} not read ({})", crate::controller::plural(n, "other PEM block", "other PEM blocks"), list.join(", ")));
        }
        if scan.damaged > 0 {
            out.notes.push(format!("{} could not be read (damaged)", crate::controller::plural(scan.damaged, "PEM block", "PEM blocks")));
        }
        if scan.over > 0 {
            out.notes.push(format!("{} past the first {} were not read", crate::controller::plural(scan.over, "PEM block", "PEM blocks"), der::MAX_BLOCKS));
        }
    } else if is_pfx(bytes) {
        out.format = "PFX";
        read_pfx(&mut out, bytes, password);
    } else if let Ok((t, rest)) = der::read(bytes) {
        let before = (out.entries.len(), out.keys.len());
        if windows_reads_certificate(t.raw) {
            out.format = "DER certificate";
            add_certificate(&mut out, t.raw);
        } else if let Some(certs) = pkcs7_certificates(t.raw).ok().filter(|c| !c.is_empty()) {
            out.format = "PKCS #7 bundle";
            for c in certs {
                add_certificate(&mut out, &c);
            }
        } else if x509::request(t.raw).is_ok() {
            out.format = "PKCS #10 request";
            add_request(&mut out, t.raw);
        } else if let Some(k) = [der::pkcs8(t.raw), der::pkcs1(t.raw), der::sec1(t.raw)].into_iter().find_map(|k| k.ok()) {
            out.format = "DER private key";
            add_key(&mut out, Ok(k), "in the file");
        }
        if (out.entries.len(), out.keys.len()) != before && !rest.is_empty() {
            out.notes.push(format!("{} after it were not read", crate::controller::plural(rest.len(), "byte", "bytes")));
        }
    }
    // Requests' own signatures; chains are built on demand (`Chainer`), the shown one's only.
    for e in out.entries.iter_mut().filter(|e| e.kind == Kind::Request) {
        e.signature_ok = Some(match &e.fields {
            Ok(f) => request_signature(&e.der, &f.spki),
            Err(_) => Err("its fields could not be read".into()),
        });
    }
    out
}

fn key_not_read(out: &mut Inspected, note: String) {
    out.keys_not_read.push(note.clone());
    out.notes.push(note);
}

fn entry(kind: Kind, der: &[u8], fields: Result<Fields, String>) -> Entry {
    use crate::hash::{digest, hex, Algo};
    Entry { kind, der: der.to_vec(), fields, sha256: hex(&digest(Algo::Sha256, der)), sha1: hex(&digest(Algo::Sha1, der)), chain: None, signature_ok: None }
}

/// A certificate is what Windows reads as one; its fields are then read from the same bytes.
fn add_certificate(out: &mut Inspected, der: &[u8]) {
    if !windows_reads_certificate(der) {
        out.notes.push("a certificate Windows cannot read was left out".into());
        return;
    }
    let fields = x509::certificate(der).map_err(|e| format!("VibeVerify could not read its fields: {e}"));
    out.entries.push(entry(Kind::Certificate, der, fields));
}

fn add_request(out: &mut Inspected, der: &[u8]) {
    match x509::request(der) {
        Ok(f) => out.entries.push(entry(Kind::Request, der, Ok(f))),
        Err(e) => out.notes.push(format!("a certificate request could not be read: {e}")),
    }
}

fn add_bundle(out: &mut Inspected, der: &[u8]) {
    match pkcs7_certificates(der) {
        Ok(certs) => {
            for c in certs {
                add_certificate(out, &c);
            }
        }
        Err(e) => out.notes.push(format!("a PKCS #7 block could not be read: {e}")),
    }
}

/// A private key: its public half, proven to belong to its private one (the secret is dropped
/// and wiped here).
fn add_key(out: &mut Inspected, key: Result<PrivateKey, der::Bad>, source: &str) {
    match key {
        Ok(k) => out.keys.push(KeyFound { what: format!("{} ({})", k.describe(), k.format), source: source.into(), public: public_of(&k) }),
        Err(e) => key_not_read(out, format!("a private key could not be read: {e}")),
    }
}

fn blob(b: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB { cbData: b.len() as u32, pbData: b.as_ptr() as *mut u8 }
}

fn last_error() -> (u32, String) {
    // SAFETY: GetLastError takes no arguments and only reads this thread's last-error value.
    let code = unsafe { windows_sys::Win32::Foundation::GetLastError() };
    (code, std::io::Error::from_raw_os_error(code as i32).to_string().trim_end_matches(['.', ' ', '\r', '\n']).to_string())
}

/// Whether Windows reads `der` as one certificate.
pub fn windows_reads_certificate(der: &[u8]) -> bool {
    if der.is_empty() || der.len() > u32::MAX as usize {
        return false;
    }
    // SAFETY: `der` is a live slice passed with its length (checked above to fit a u32); Windows
    // copies the bytes into the context, and a context it returns is freed once, right away.
    unsafe {
        let c = CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32);
        if c.is_null() {
            return false;
        }
        CertFreeCertificateContext(c);
    }
    true
}

/// The certificates of a store, as DER, in the store's order.
///
/// # Safety
/// `store` must be an open certificate store handle that stays open for the call.
unsafe fn store_certificates(store: HCERTSTORE) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut c: *mut CERT_CONTEXT = std::ptr::null_mut();
    loop {
        // SAFETY: `store` is open (the caller's promise), and `c` is null or the context the last
        // call returned, which this call frees as it moves on.
        c = unsafe { CertEnumCertificatesInStore(store, c) };
        if c.is_null() {
            break;
        }
        // SAFETY: `c` is a non-null context from the store, valid until the next enumeration call.
        let cx = unsafe { &*c };
        // SAFETY: the context holds `cbCertEncoded` bytes at `pbCertEncoded`; they are copied out
        // before the next call frees it.
        out.push(unsafe { std::slice::from_raw_parts(cx.pbCertEncoded, cx.cbCertEncoded as usize) }.to_vec());
    }
    out
}

/// The certificates of a PKCS #7 message (a `.p7b`), through a store of its own.
pub fn pkcs7_certificates(der: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let b = blob(der);
    // SAFETY: `b` points at `der` with its length and both outlive the call (the store keeps its
    // own copy of what it decodes); the store is checked for null, read while open and closed once.
    unsafe {
        let store = CertOpenStore(CERT_STORE_PROV_PKCS7, ENCODING, 0, 0, &b as *const _ as *const _);
        if store.is_null() {
            return Err(last_error().1);
        }
        let certs = store_certificates(store);
        CertCloseStore(store, 0);
        Ok(certs)
    }
}

fn is_pfx(bytes: &[u8]) -> bool {
    // SAFETY: the blob points at `bytes` with its length (checked to fit a u32), alive for the
    // call; Windows only reads it.
    !bytes.is_empty() && bytes.len() < u32::MAX as usize && unsafe { PFXIsPFXBlob(&blob(bytes)) } != 0
}

/// A PFX: its certificates, and each key's public half (exported from the in-memory key Windows
/// imported it into, so it is the key the PFX really holds).
fn read_pfx(out: &mut Inspected, bytes: &[u8], password: Option<&str>) {
    let b = blob(bytes);
    // The password as Windows takes it, wiped once used.
    let pw: Zeroizing<Vec<u16>> = match password {
        Some(p) => Zeroizing::new(p.encode_utf16().chain(Some(0)).collect()),
        None => {
            // No password asked yet: an empty one (written either way by different tools).
            let empty = [0u16];
            // SAFETY: `b` points at `bytes` with its length; `empty` is a NUL-terminated wide
            // string and a null password is one Windows takes. Both live through the calls.
            let ok = unsafe { PFXVerifyPassword(&b, empty.as_ptr(), 0) != 0 || PFXVerifyPassword(&b, std::ptr::null(), 0) != 0 };
            if !ok {
                out.pfx = Pfx::Locked;
                return;
            }
            Zeroizing::new(vec![0u16])
        }
    };
    // In memory only, through CNG (with a legacy CSP the key is dropped, not kept in memory).
    // Never CRYPT_USER_PROTECTED (a dialog) or CRYPT_EXPORTABLE.
    const FLAGS: u32 = PKCS12_NO_PERSIST_KEY | PKCS12_ALWAYS_CNG_KSP;
    // SAFETY: `b` points at `bytes` with its length and `pw` is a NUL-terminated UTF-16 string,
    // both alive through the call; the store it returns is checked for null and closed below.
    let store = unsafe { PFXImportCertStore(&b, pw.as_ptr(), FLAGS) };
    // SAFETY: as above, with a null password, which Windows takes as none.
    let store = if store.is_null() && password.is_none() { unsafe { PFXImportCertStore(&b, std::ptr::null(), FLAGS) } } else { store };
    drop(pw);
    if store.is_null() {
        let (code, words) = last_error();
        // Bad Data: a PFX without a MAC passes the password check whatever the password, and its
        // import then fails; a wrong password and damage look the same (R-ADD-VERIFY-5).
        let bad_data = code == windows_sys::Win32::Foundation::NTE_BAD_DATA as u32;
        if code == windows_sys::Win32::Foundation::ERROR_INVALID_PASSWORD || bad_data {
            out.pfx = if password.is_some() { Pfx::WrongPassword } else { Pfx::Locked };
            out.pfx_unsure = bad_data;
        } else {
            out.pfx = Pfx::Open;
            out.notes.push(format!("Windows could not open the PFX: {words}"));
        }
        return;
    }
    out.pfx = Pfx::Open;
    // SAFETY: `store` is the non-null store imported above and stays open through the loop. Each
    // context the enumeration returns is valid until the next call: its bytes are copied out and
    // its key is read before then. The store is closed once, after the loop.
    unsafe {
        let mut c: *mut CERT_CONTEXT = std::ptr::null_mut();
        loop {
            c = CertEnumCertificatesInStore(store, c);
            if c.is_null() {
                break;
            }
            let cx = &*c;
            let der = std::slice::from_raw_parts(cx.pbCertEncoded, cx.cbCertEncoded as usize).to_vec();
            if let Some(public) = pfx_key_public(c) {
                let what = match &public {
                    Ok(p) => format!("{} (in the PFX)", key_words(p)),
                    Err(_) => "a private key (in the PFX)".into(),
                };
                if !out.keys.iter().any(|k| matches!((&k.public, &public), (Ok(a), Ok(b)) if a.same(b))) {
                    out.keys.push(KeyFound { what, source: "in the file".into(), public });
                }
            }
            add_certificate(out, &der);
        }
        CertCloseStore(store, 0);
    }
}

/// The public half of the private key a PFX certificate came with; None when it has none.
///
/// # Safety
/// `c` must be a valid certificate context whose store stays open for the call.
unsafe fn pfx_key_public(c: *const CERT_CONTEXT) -> Option<Result<PubKey, String>> {
    // `PKCS12_NO_PERSIST_KEY` keeps the imported key as an in-memory CNG key handle on its
    // certificate (CERT_NCRYPT_KEY_HANDLE_PROP_ID); the certificate owns it (freed with the
    // store). A certificate without the property came without a key.
    let mut key: usize = 0;
    let mut len = std::mem::size_of::<usize>() as u32;
    // SAFETY: `c` is valid (the caller's promise); the property is a handle-sized value, and `key`
    // is a usize with `len` set to its size, so Windows writes no more than it holds.
    let ok = unsafe { CertGetCertificateContextProperty(c, CERT_NCRYPT_KEY_HANDLE_PROP_ID, &mut key as *mut usize as *mut _, &mut len) };
    if ok == 0 || key == 0 {
        return None;
    }
    // SAFETY: `key` is the CNG key handle the certificate owns, alive as long as its store, which
    // the caller keeps open.
    Some(unsafe { export_public(key, CERT_NCRYPT_KEY_SPEC) })
}

/// # Safety
/// `key` must be a valid key handle of the kind `spec` names, alive for the call.
unsafe fn export_public(key: HCRYPTPROV_OR_NCRYPT_KEY_HANDLE, spec: CERT_KEY_SPEC) -> Result<PubKey, String> {
    let mut len = 0u32;
    // SAFETY: `key` is valid (the caller's promise). The first call only asks for the size; the
    // buffer then holds at least `len` bytes, 8-byte aligned for the pointers in
    // CERT_PUBLIC_KEY_INFO, and `info` is read only after Windows has filled it. Its pointers
    // point into `buf`, which lives until the function returns.
    unsafe {
        if CryptExportPublicKeyInfoEx(key, spec, X509_ASN_ENCODING, std::ptr::null(), 0, std::ptr::null(), std::ptr::null_mut(), &mut len) == 0 || len == 0 {
            return Err(format!("Windows could not give its public half: {}", last_error().1));
        }
        // u64s: CERT_PUBLIC_KEY_INFO wants pointer alignment.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let info = buf.as_mut_ptr() as *mut CERT_PUBLIC_KEY_INFO;
        if CryptExportPublicKeyInfoEx(key, spec, X509_ASN_ENCODING, std::ptr::null(), 0, std::ptr::null(), info, &mut len) == 0 {
            return Err(format!("Windows could not give its public half: {}", last_error().1));
        }
        spki_of(&*info).map_err(|e| format!("its public half could not be read: {e}"))
    }
}

/// A CERT_PUBLIC_KEY_INFO Windows filled in, as a `PubKey`.
///
/// # Safety
/// Each pointer in `info` must be null or valid for the length beside it, as Windows fills them,
/// and its object id a NUL-terminated string.
unsafe fn spki_of(info: &CERT_PUBLIC_KEY_INFO) -> Result<PubKey, der::Bad> {
    // SAFETY: a non-null pointer and its count come from the same `info`, which the caller vouches
    // for; a null pointer or a zero count gives an empty slice without a read.
    let slice = |p: *const u8, n: u32| if p.is_null() || n == 0 { &[][..] } else { unsafe { std::slice::from_raw_parts(p, n as usize) } };
    if info.Algorithm.pszObjId.is_null() {
        return Err("no algorithm");
    }
    // SAFETY: `pszObjId` is not null (checked above) and is a NUL-terminated string (the caller's
    // promise).
    let oid = unsafe { std::ffi::CStr::from_ptr(info.Algorithm.pszObjId as *const std::ffi::c_char) }.to_string_lossy().into_owned();
    let params = slice(info.Algorithm.Parameters.pbData, info.Algorithm.Parameters.cbData);
    if info.PublicKey.cUnusedBits != 0 {
        return Err("a key that is not whole bytes");
    }
    PubKey::from_spki(&oid, params, slice(info.PublicKey.pbData, info.PublicKey.cbData))
}

/// "RSA 2048 bits", "EC P-256", "Ed25519".
pub fn key_words(p: &PubKey) -> String {
    match p {
        PubKey::Rsa { n, .. } => format!("RSA {} bits", der::bit_len(n)),
        PubKey::Ec { curve, .. } => format!("EC {}", der::curve_name(curve)),
        PubKey::Ed25519(_) => "Ed25519".into(),
        PubKey::Other { alg, .. } => x509::key_alg_name(alg),
    }
}

/// A private key's public half, once Windows (in-process CNG, no key store) has accepted its
/// parts as one key: an RSA modulus that is not its primes' product, or an EC point that is not
/// its scalar's, is refused, so a file cannot claim a certificate's public key for a private
/// key that does not go with it. Ed25519's public key is derived from the seed.
pub fn public_of(k: &PrivateKey) -> Result<PubKey, String> {
    match &k.secret {
        Secret::Rsa { n, e, p, q } => {
            let mut b = Zeroizing::new(Vec::with_capacity(24 + n.len() + e.len() + p.len() + q.len()));
            for v in [BCRYPT_RSAPRIVATE_MAGIC, der::bit_len(n) as u32, e.len() as u32, n.len() as u32, p.len() as u32, q.len() as u32] {
                b.extend_from_slice(&v.to_le_bytes());
            }
            b.extend_from_slice(e);
            b.extend_from_slice(n);
            b.extend_from_slice(p);
            b.extend_from_slice(q);
            cng_accepts(BCRYPT_RSA_ALG_HANDLE, BCRYPT_RSAPRIVATE_BLOB, &b)?;
            Ok(PubKey::Rsa { n: n.clone(), e: e.clone() })
        }
        Secret::Ec { curve, point, d } => {
            let (size, magic, alg) = match curve.as_str() {
                "1.2.840.10045.3.1.7" => (32, BCRYPT_ECDSA_PRIVATE_P256_MAGIC, BCRYPT_ECDSA_P256_ALG_HANDLE),
                "1.3.132.0.34" => (48, BCRYPT_ECDSA_PRIVATE_P384_MAGIC, BCRYPT_ECDSA_P384_ALG_HANDLE),
                "1.3.132.0.35" => (66, BCRYPT_ECDSA_PRIVATE_P521_MAGIC, BCRYPT_ECDSA_P521_ALG_HANDLE),
                c => return Err(format!("Windows does not know the curve {}, so VibeVerify cannot tell", der::curve_name(c))),
            };
            let Some(pt) = point else {
                return Err("the file holds this EC key without its public point, so VibeVerify cannot tell".into());
            };
            if pt.len() != 1 + 2 * size || pt[0] != 4 || d.len() > size {
                return Err("its public point is not in the form Windows takes".into());
            }
            let mut b = Zeroizing::new(Vec::with_capacity(8 + 3 * size));
            b.extend_from_slice(&magic.to_le_bytes());
            b.extend_from_slice(&(size as u32).to_le_bytes());
            b.extend_from_slice(&pt[1..]);
            b.extend(std::iter::repeat_n(0u8, size - d.len()));
            b.extend_from_slice(d);
            cng_accepts(alg, BCRYPT_ECCPRIVATE_BLOB, &b)?;
            Ok(PubKey::Ec { curve: curve.clone(), point: pt.clone() })
        }
        Secret::Ed25519 { seed } => {
            // Borrowed as the array the key takes, never copied out (RINF-6).
            let seed: &[u8; 32] = seed.as_slice().try_into().map_err(|_| "an Ed25519 key that is not 32 bytes".to_string())?;
            Ok(PubKey::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed).verifying_key().to_bytes()))
        }
        Secret::Unknown { alg } => Err(format!("VibeVerify does not read {} keys", x509::key_alg_name(alg))),
    }
}

/// Whether CNG imports the key blob (it checks the parts against each other); the key handle
/// is destroyed at once.
fn cng_accepts(alg: BCRYPT_ALG_HANDLE, kind: windows_sys::core::PCWSTR, b: &[u8]) -> Result<(), String> {
    let mut h: BCRYPT_KEY_HANDLE = std::ptr::null_mut();
    // SAFETY: `alg` is one of CNG's built-in pseudo-handles, valid for the whole process; `kind` is
    // a static wide string; `b` is a live slice passed with its length; `h` receives the handle.
    let st = unsafe { BCryptImportKeyPair(alg, std::ptr::null_mut(), kind, &mut h, b.as_ptr(), b.len() as u32, 0) };
    if !h.is_null() {
        // SAFETY: `h` is the key handle the import just made, destroyed once, here.
        unsafe { BCryptDestroyKey(h) };
    }
    if st < 0 {
        return Err(format!("its parts do not make one key (Windows refused it, {:#010x})", st as u32));
    }
    Ok(())
}

/// Whether a request's own signature checks out with the key it holds (Windows' check).
pub fn request_signature(der: &[u8], spki: &[u8]) -> Result<bool, String> {
    // SAFETY: `spki` and `der` are live slices passed with their lengths. CRYPT_DECODE_ALLOC_FLAG
    // makes Windows allocate the decoded `info` (written through the pointer to it); `info` is
    // used for the check and then freed once with LocalFree. The last error is read before that.
    unsafe {
        let mut info: *mut CERT_PUBLIC_KEY_INFO = std::ptr::null_mut();
        let mut len = 0u32;
        if CryptDecodeObjectEx(X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO, spki.as_ptr(), spki.len() as u32, CRYPT_DECODE_ALLOC_FLAG, std::ptr::null(), &mut info as *mut _ as *mut _, &mut len) == 0 {
            return Err(format!("Windows could not read its key: {}", last_error().1));
        }
        let b = blob(der);
        let ok = CryptVerifyCertificateSignatureEx(0, X509_ASN_ENCODING, CRYPT_VERIFY_CERT_SIGN_SUBJECT_BLOB, &b as *const _ as *const _, CRYPT_VERIFY_CERT_SIGN_ISSUER_PUBKEY, info as *const _, 0, std::ptr::null_mut());
        let err = last_error();
        windows_sys::Win32::Foundation::LocalFree(info as *mut _);
        if ok != 0 {
            return Ok(true);
        }
        // NTE_BAD_SIGNATURE (CryptoAPI) or STATUS_INVALID_SIGNATURE (CNG under it).
        if err.0 == windows_sys::Win32::Foundation::NTE_BAD_SIGNATURE as u32 || err.0 == 0xC000_A000 {
            return Ok(false);
        }
        Err(format!("Windows could not check it: {}", err.1))
    }
}

/// CERT_TRUST_* bits (wincrypt.h).
pub mod trust {
    pub const NOT_TIME_VALID: u32 = 0x1;
    pub const REVOKED: u32 = 0x4;
    pub const NOT_SIGNATURE_VALID: u32 = 0x8;
    pub const NOT_VALID_FOR_USAGE: u32 = 0x10;
    pub const UNTRUSTED_ROOT: u32 = 0x20;
    pub const REVOCATION_UNKNOWN: u32 = 0x40;
    pub const CYCLIC: u32 = 0x80;
    pub const INVALID_EXTENSION: u32 = 0x100;
    pub const INVALID_POLICY: u32 = 0x200;
    pub const INVALID_BASIC_CONSTRAINTS: u32 = 0x400;
    pub const INVALID_NAME_CONSTRAINTS: u32 = 0x800 | 0x1000 | 0x2000 | 0x4000 | 0x8000;
    pub const PARTIAL_CHAIN: u32 = 0x10000;
    pub const WEAK_SIGNATURE: u32 = 0x100000;
    pub const OFFLINE_REVOCATION: u32 = 0x1000000;
    pub const NO_ISSUANCE_POLICY: u32 = 0x2000000;
    pub const EXPLICIT_DISTRUST: u32 = 0x4000000;
    pub const UNSUPPORTED_CRITICAL_EXT: u32 = 0x8000000;
}

/// The file's certificates in one memory store, made once per file: every chain of the file is
/// built against it (a fresh store of every certificate for each chain cost seconds for a bundle
/// of thousands, R-ADD-VERIFY-3). Store functions are thread-safe, so workers share it.
pub struct Chainer {
    /// The HCERTSTORE, as an address (closed once, on drop).
    store: usize,
    /// The file's certificates by SHA-256 (a link "in the file").
    in_file: std::collections::HashSet<String>,
}

impl Chainer {
    pub fn new(entries: &[Entry]) -> Result<Chainer, String> {
        // SAFETY: the memory store is checked for null before use; each certificate is added from
        // a live slice with its length (Windows copies it, no context is asked back). The store is
        // kept as an address and closed once, in Drop.
        unsafe {
            let store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, std::ptr::null());
            if store.is_null() {
                return Err(last_error().1);
            }
            let mut in_file = std::collections::HashSet::new();
            for e in entries.iter().filter(|e| e.kind == Kind::Certificate) {
                CertAddEncodedCertificateToStore(store, X509_ASN_ENCODING, e.der.as_ptr(), e.der.len() as u32, CERT_STORE_ADD_ALWAYS, std::ptr::null_mut());
                in_file.insert(e.sha256.clone());
            }
            Ok(Chainer { store: store as usize, in_file })
        }
    }

    /// The chain of `der` as Windows builds it, with the file's certificates as an extra place
    /// to find issuers. Offline unless `online`: no URL is fetched (AIA off, cache only),
    /// Windows' root list is not updated, and revocation is not asked for.
    pub fn chain(&self, der: &[u8], online: bool) -> Result<Chain, String> {
        use crate::hash::{Algo, digest, hex};
        // SAFETY: `der` is a live slice with its length, and `leaf` is checked for null and freed
        // once at the end. `para` is zeroed with its cbSize set. `self.store` is open while `self`
        // lives. `ctx` is read only after a call that succeeded, its first chain's elements walked
        // within the counts Windows gives (each element's bytes copied or hashed in place), and
        // it is freed once after its last use.
        unsafe {
            let leaf = CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), der.len() as u32);
            if leaf.is_null() {
                return Err("Windows cannot read it".into());
            }
            let mut para: CERT_CHAIN_PARA = std::mem::zeroed();
            para.cbSize = std::mem::size_of::<CERT_CHAIN_PARA>() as u32;
            let flags = if online {
                para.dwUrlRetrievalTimeout = 15_000;
                0
            } else {
                CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AIA | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE
            };
            let mut ctx: *mut CERT_CHAIN_CONTEXT = std::ptr::null_mut();
            let ok = CertGetCertificateChain(std::ptr::null_mut(), leaf, std::ptr::null(), self.store as HCERTSTORE, &para, flags, std::ptr::null(), &mut ctx);
            let err = last_error();
            let result = if ok == 0 || ctx.is_null() {
                Err(format!("Windows could not build it: {}", err.1))
            } else {
                let c = &*ctx;
                let mut links = Vec::new();
                if c.cChain > 0 && !c.rgpChain.is_null() {
                    let simple = &**c.rgpChain;
                    for i in 0..simple.cElement as usize {
                        let el = &**simple.rgpElement.add(i);
                        let cx = &*el.pCertContext;
                        let bytes = std::slice::from_raw_parts(cx.pbCertEncoded, cx.cbCertEncoded as usize);
                        let f = x509::certificate(bytes);
                        links.push(Link {
                            name: f.as_ref().map(|f| f.subject.short()).unwrap_or_else(|_| "(a certificate VibeVerify could not read)".into()),
                            in_file: self.in_file.contains(&hex(&digest(Algo::Sha256, bytes))),
                            errors: el.TrustStatus.dwErrorStatus,
                            signature_alg: f.map(|f| f.signature_alg).unwrap_or_default(),
                        });
                    }
                }
                let errors = c.TrustStatus.dwErrorStatus;
                CertFreeCertificateChain(ctx);
                Ok(Chain { links, errors, online })
            };
            CertFreeCertificateContext(leaf);
            result
        }
    }
}

impl Drop for Chainer {
    fn drop(&mut self) {
        // SAFETY: `self.store` is the store `new` opened, and this is the only place it is closed.
        unsafe { CertCloseStore(self.store as HCERTSTORE, 0) };
    }
}

/// Every certificate's chain, offline, through one store (tests).
pub fn build_chains(ins: &mut Inspected) {
    let Ok(ch) = Chainer::new(&ins.entries) else { return };
    for e in ins.entries.iter_mut().filter(|e| e.kind == Kind::Certificate) {
        e.chain = Some(ch.chain(&e.der, false));
    }
}

// ---------- which key goes with which ----------

/// Whether the file's (or a picked) private key goes with an entry.
#[derive(Clone, Debug, PartialEq)]
pub enum KeyMatch {
    /// No private key to compare with.
    NoKey,
    /// Key `k` is this entry's.
    Matches(usize),
    /// The key belongs to entry `i` (another of the file).
    ForAnother(usize),
    /// No key matches any entry.
    NoMatch,
    /// It cannot be told, and why.
    Unknown(String),
}

pub fn key_match(entries: &[Entry], keys: &[KeyFound], i: usize) -> KeyMatch {
    if keys.is_empty() {
        return KeyMatch::NoKey;
    }
    let public = |e: &Entry| e.fields.as_ref().ok().and_then(|f| f.public.as_ref().ok()).cloned();
    let Some(mine) = entries.get(i).and_then(public) else {
        return KeyMatch::Unknown("its public key could not be read".into());
    };
    if let Some(k) = keys.iter().position(|k| k.public.as_ref().is_ok_and(|p| p.same(&mine))) {
        return KeyMatch::Matches(k);
    }
    for k in keys.iter().filter_map(|k| k.public.as_ref().ok()) {
        if let Some(j) = entries.iter().position(|e| public(e).is_some_and(|p| p.same(k))) {
            return KeyMatch::ForAnother(j);
        }
    }
    match keys.iter().find_map(|k| k.public.as_ref().err()) {
        Some(why) => KeyMatch::Unknown(why.clone()),
        None => KeyMatch::NoMatch,
    }
}

/// The entry shown first: the one a private key belongs to, else the first certificate that
/// issued none of the others (the end of a chain), else the first.
pub fn first_shown(entries: &[Entry], keys: &[KeyFound]) -> usize {
    if let Some(i) = (0..entries.len()).find(|&i| matches!(key_match(entries, keys, i), KeyMatch::Matches(_))) {
        return i;
    }
    let issued_another = |i: usize| {
        let Ok(me) = &entries[i].fields else { return false };
        entries.iter().enumerate().any(|(j, e)| j != i && e.fields.as_ref().is_ok_and(|f| f.issuer.as_ref() == Some(&me.subject) && !f.self_issued()))
    };
    (0..entries.len()).find(|&i| !issued_another(i)).unwrap_or(0)
}

// ---------- words ----------

/// "2025-01-01 00:00 UTC" (certificates count in UTC; dates before 1970 too).
pub fn date(unix: i64) -> String {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02} UTC", secs / 3600, secs % 3600 / 60)
}

fn days(n: i64) -> String {
    crate::controller::plural(n as usize, "day", "days")
}

/// A certificate's validity at `now`: danger outside it, warn in its last 30 days.
pub fn validity(nb: i64, na: i64, now: i64) -> (Tone, String) {
    if now < nb {
        let n = (nb - now) / 86_400;
        return (Tone::Danger, if n == 0 { format!("Not valid until {} (within a day)", date(nb)) } else { format!("Not valid until {} (in {})", date(nb), days(n)) });
    }
    if now >= na {
        let n = (now - na) / 86_400;
        return (Tone::Danger, if n == 0 { format!("Expired {} (less than a day ago)", date(na)) } else { format!("Expired {} ago ({})", days(n), date(na)) });
    }
    let n = (na - now) / 86_400;
    let tone = if n < 30 { Tone::Warn } else { Tone::Ok };
    (tone, if n == 0 { format!("Expires within a day ({})", date(na)) } else { format!("Expires in {} ({})", days(n), date(na)) })
}

/// A chain in words: its tone, a short line (for the header), and the line under the links.
pub fn chain_words(c: &Chain) -> (Tone, String) {
    use trust::*;
    let e = c.errors;
    let first = |bit: u32| c.links.iter().find(|l| l.errors & bit != 0).map(|l| crate::minisign::clean(&l.name, 80)).unwrap_or_default();
    let root = c.links.last().map(|l| crate::minisign::clean(&l.name, 80)).unwrap_or_default();
    let invalid = INVALID_EXTENSION | INVALID_POLICY | INVALID_BASIC_CONSTRAINTS | INVALID_NAME_CONSTRAINTS | CYCLIC | UNSUPPORTED_CRITICAL_EXT | NOT_VALID_FOR_USAGE | NO_ISSUANCE_POLICY;
    // Windows cannot check Ed25519 or Ed448 signatures: unknown, not "does not check out".
    let unknown_alg = c.links.iter().any(|l| matches!(l.signature_alg.as_str(), der::ED25519 | der::ED448));
    if e & EXPLICIT_DISTRUST != 0 {
        (Tone::Danger, format!("Distrusted by Windows ({})", first(EXPLICIT_DISTRUST)))
    } else if e & REVOKED != 0 {
        (Tone::Danger, format!("Revoked ({}), as Windows has it cached", first(REVOKED)))
    } else if e & NOT_SIGNATURE_VALID != 0 && unknown_alg {
        (Tone::Warn, "Windows cannot check Ed25519 or Ed448 signatures, so the chain is not checked".into())
    } else if e & NOT_SIGNATURE_VALID != 0 {
        (Tone::Danger, format!("A signature in the chain does not check out ({})", first(NOT_SIGNATURE_VALID)))
    } else if e & NOT_TIME_VALID != 0 {
        (Tone::Danger, format!("Not valid now: {} is expired or not yet valid", first(NOT_TIME_VALID)))
    } else if e & invalid != 0 {
        (Tone::Danger, format!("Not valid: {} breaks a rule of the chain (its extensions, constraints or usage)", first(invalid)))
    } else if e & PARTIAL_CHAIN != 0 {
        (Tone::Warn, format!("Incomplete: the issuer of {root} was found neither in the file nor on this computer"))
    } else if e & UNTRUSTED_ROOT != 0 && c.links.len() == 1 {
        (Tone::Warn, "Self-signed, and Windows does not trust it".into())
    } else if e & UNTRUSTED_ROOT != 0 {
        (Tone::Warn, format!("Ends at a root Windows does not trust ({root})"))
    } else if e & WEAK_SIGNATURE != 0 {
        (Tone::Warn, "Trusted by Windows, but signed with a weak algorithm".into())
    } else if e & !(REVOCATION_UNKNOWN | OFFLINE_REVOCATION) != 0 {
        (Tone::Warn, format!("Windows has doubts it does not name ({e:#x})"))
    } else {
        (Tone::Ok, format!("Trusted by Windows (root: {root})"))
    }
}

/// The worse of two tones (danger first, as the verdict ranks).
pub fn worse(a: Tone, b: Tone) -> Tone {
    let rank = |t: Tone| match t {
        Tone::Danger => 4,
        Tone::Warn => 3,
        Tone::Busy => 2,
        Tone::Ok => 1,
        Tone::Neutral => 0,
    };
    if rank(b) > rank(a) { b } else { a }
}

/// The key line for an entry: tone and words. `unread`: private keys that are there but were not
/// read (encrypted, damaged); with one, "matches nothing" is not known (R-ADD-VERIFY-4).
pub fn key_words_for(entries: &[Entry], keys: &[KeyFound], i: usize, unread: &[String]) -> (Tone, String) {
    let what = |k: usize| keys.get(k).map(|k| format!("{}, {}", k.what, k.source)).unwrap_or_default();
    let noun = match entries.get(i).map(|e| e.kind) {
        Some(Kind::Request) => "request",
        _ => "certificate",
    };
    let (tone, mut words) = match key_match(entries, keys, i) {
        KeyMatch::NoKey if !unread.is_empty() => (Tone::Neutral, "No private key was read here: Match a key… compares one with it".into()),
        KeyMatch::NoKey => (Tone::Neutral, "No private key here: Match a key… compares one with it".into()),
        KeyMatch::Matches(k) => (Tone::Ok, format!("The private key matches this {noun} ({})", what(k))),
        KeyMatch::ForAnother(j) => (Tone::Neutral, format!("The private key is for another one in the file: {}", crate::minisign::clean(&entries[j].short(), 120))),
        KeyMatch::NoMatch if !unread.is_empty() => (Tone::Warn, format!("The private key read matches no certificate or request here ({}), but a key that was not read may", what(0))),
        KeyMatch::NoMatch => (Tone::Danger, format!("The private key matches no certificate or request here ({})", what(0))),
        KeyMatch::Unknown(why) => (Tone::Warn, format!("Cannot tell whether the private key matches: {why}")),
    };
    if !unread.is_empty() {
        words.push_str(&format!(" · not read: {}", unread.join("; ")));
    }
    (tone, words)
}

/// The header of the certificate view: tone, title, detail. `unread` as for `key_words_for`.
pub fn headline(ins: &Inspected, keys: &[KeyFound], shown: usize, now: i64, unread: &[String]) -> (Tone, String, String) {
    match (ins.pfx, ins.pfx_unsure) {
        (Pfx::Locked, false) => return (Tone::Neutral, "Password needed".into(), "This PFX file is protected by a password: type it to open the file. It is not kept.".into()),
        (Pfx::Locked, true) => return (Tone::Neutral, "Password needed".into(), "Windows could not open this PFX file without a password. It has no integrity check, so a missing password and damage look the same: type its password to open it. It is not kept.".into()),
        (Pfx::WrongPassword, false) => return (Tone::Danger, "Wrong password".into(), "Windows could not open the PFX file with that password. Try again.".into()),
        (Pfx::WrongPassword, true) => return (Tone::Danger, "Wrong password, or the file is damaged".into(), "Windows could not open the PFX file with that password. It has no integrity check, so a wrong password and damage look the same. Try again.".into()),
        _ => {}
    }
    let Some(e) = ins.entries.get(shown) else {
        if !keys.is_empty() {
            let k = &keys[0];
            return (Tone::Neutral, "Private key".into(), format!("{}. No certificate in this file: open the certificate and use Match a key…, or drop this file on it. The key itself is never shown.", k.what));
        }
        if !ins.format.is_empty() {
            return (Tone::Warn, "Nothing VibeVerify reads in it".into(), format!("A {} file, but what is in it was not read (see below). Hash this file checks it as a download.", ins.format));
        }
        return (Tone::Neutral, "Not a certificate file".into(), "No certificate, request, private key or bundle VibeVerify reads is in it. Hash this file checks it as a download.".into());
    };
    let name = crate::minisign::clean(&e.short(), 120);
    let f = match &e.fields {
        Ok(f) => f,
        Err(why) => return (Tone::Warn, if e.kind == Kind::Request { "Request".into() } else { "Certificate".into() }, why.clone()),
    };
    let mut tone = Tone::Neutral;
    let mut parts = Vec::new();
    let title = match e.kind {
        Kind::Certificate => {
            let (t, w) = validity(f.not_before.unwrap_or(i64::MIN), f.not_after.unwrap_or(i64::MAX), now);
            tone = worse(tone, t);
            parts.push(w);
            match &e.chain {
                Some(Ok(c)) => {
                    let (t, w) = chain_words(c);
                    tone = worse(tone, t);
                    parts.push(w);
                }
                Some(Err(why)) => {
                    tone = worse(tone, Tone::Warn);
                    parts.push(format!("Chain not built: {why}"));
                }
                None => parts.push("Chain not built yet".into()),
            }
            format!("Certificate for {name}")
        }
        Kind::Request => {
            match &e.signature_ok {
                Some(Ok(true)) => parts.push("A certificate request; its own signature checks out".into()),
                Some(Ok(false)) => {
                    tone = Tone::Danger;
                    parts.push("A certificate request whose own signature does not check out".into());
                }
                Some(Err(why)) => {
                    tone = Tone::Warn;
                    parts.push(format!("A certificate request; its signature was not checked: {why}"));
                }
                None => parts.push("A certificate request".into()),
            }
            format!("Request for {name}")
        }
    };
    if x509::signature_name(&f.signature_alg).1 {
        tone = worse(tone, Tone::Warn);
        parts.push("signed with a weak algorithm".into());
    }
    let (kt, kw) = key_words_for(&ins.entries, keys, shown, unread);
    if kt != Tone::Neutral {
        tone = worse(tone, kt);
        parts.push(kw);
    }
    (tone, title, parts.join(" · "))
}
