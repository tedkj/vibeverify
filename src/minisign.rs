//! Minisign signatures, VibeWare's above all. A VibeWare download is "Signed by VibeWare" only
//! when it passes exactly what VibeFTP's updater insists on (app/src/updater.rs there):
//!
//! 1. the trusted comment's own signature checks out under the key (`comment_signed`, the
//!    updater's function, Ed25519 over the signature and the comment);
//! 2. the signature over the file's bytes checks out (minisign-verify, prehashed only: no legacy
//!    signatures), which checks the comment's signature once more;
//! 3. the trusted comment (`timestamp:..\tfile:..\tversion:..`, as VibeFTP's release tool writes
//!    it) names this very file and a readable version.
//!
//! Other publishers' keys can be added (pasted with a name); their signatures get the same
//! checks 1 and 2, and a `file:` field, when their comment has one, must name the file too.

use base64::Engine;
use minisign_verify::{PublicKey, Signature, StreamVerifier};
use std::path::{Path, PathBuf};

/// VibeWare's release key: the one VibeFTP's updater trusts (`PUBLIC_KEY` in
/// VibeFTP/app/src/updater.rs, which a test holds this copy to).
pub const PUBLIC_KEY: &str = "RWRtiPHhr0TNUFN/XkthdjPMyH1O9YUG07Ge9MyAFamDUBzJ2agHr7EA";

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// A public key the user trusts (or VibeWare's own).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub name: String,
    /// The key line as minisign prints it (`RW...`).
    pub line: String,
    pub id: [u8; 8],
    /// VibeWare's release key: its signatures must also pass the release checks.
    pub vibeware: bool,
}

impl Key {
    /// VibeWare's built-in key.
    pub fn vibeware() -> Key {
        Key::vibeware_from(PUBLIC_KEY).expect("the built-in key is valid")
    }

    /// A key trusted as VibeWare's release key (the built-in one; the window tests hand in a
    /// throwaway one through the controller's `Deps`).
    pub fn vibeware_from(line: &str) -> Result<Key, String> {
        let mut k = Key::parse_any("VibeWare", line)?;
        k.vibeware = true;
        Ok(k)
    }

    /// A key the user adds. "VibeWare" (in any case or spacing) is reserved for the built-in key:
    /// another key under that name would read as VibeWare's signature.
    pub fn parse(name: &str, text: &str) -> Result<Key, String> {
        let squeezed: String = name.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase();
        if squeezed == "vibeware" {
            return Err("\"VibeWare\" is the built-in key's name; give this key its publisher's".into());
        }
        Key::parse_any(name, text)
    }

    /// A key from what was pasted: the `RW...` line alone, or a whole `minisign.pub` (its
    /// "untrusted comment" line and the key line).
    fn parse_any(name: &str, text: &str) -> Result<Key, String> {
        let name = clean(name.trim(), 60);
        if name.is_empty() {
            return Err("Give the key a name (whose key is it?)".into());
        }
        let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with("untrusted comment:")).collect();
        let [line] = lines.as_slice() else {
            return Err(if lines.is_empty() { "Paste the publisher's minisign public key (it starts with RW)".into() } else { "Paste one key: the line that starts with RW".into() });
        };
        let b = B64.decode(line).map_err(|_| "Not a minisign public key: it is not base64".to_string())?;
        if b.len() != 42 || &b[..2] != b"Ed" {
            return Err("Not a minisign public key (an Ed25519 key line is 56 characters and starts with RW)".into());
        }
        PublicKey::from_base64(line).map_err(|_| "Not a minisign public key".to_string())?;
        Ok(Key { name, line: line.to_string(), id: b[2..10].try_into().unwrap(), vibeware: false })
    }

    /// The key ID as minisign prints it (the 8 bytes as a little-endian number, in hex).
    pub fn id_text(&self) -> String {
        id_text(&self.id)
    }
}

pub fn id_text(id: &[u8; 8]) -> String {
    format!("{:016X}", u64::from_le_bytes(*id))
}

/// Characters that change how text around them reads without showing themselves: control
/// characters, bidirectional overrides, isolates and marks, zero-width spaces and line
/// separators, the BOM, the soft hyphen and the Unicode tag characters (U+E0000..U+E007F): the
/// template's set (VibeTemplate's `text.rs`, IN-VibeVerify-2). The joiners U+200C
/// (ZWNJ) and U+200D (ZWJ) are not among them: emoji sequences and Persian, Arabic and Indic
/// names need them (family rule, 2026-10-20).
pub fn invisible(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}')
}

/// Text from outside, made safe to show: invisible characters out, at most `max` characters. A
/// line or paragraph separator becomes a space (two words, one line), as in the template.
pub fn clean(s: &str, max: usize) -> String {
    let t: String = s.chars().map(|c| if matches!(c, '\u{2028}' | '\u{2029}') { ' ' } else { c }).filter(|c| !invisible(*c)).collect();
    if t.chars().count() > max { t.chars().take(max - 1).chain(std::iter::once('…')).collect() } else { t }
}

/// The signature files VibeVerify looks for next to a file: `<file>.minisig` (minisign's own
/// name), then `<file>.sig` (VibeFTP's releases, Tauri's base64 wrapping).
pub fn signature_files(file: &Path) -> [PathBuf; 2] {
    let name = file.as_os_str();
    let with = |ext: &str| {
        let mut s = name.to_os_string();
        s.push(ext);
        PathBuf::from(s)
    };
    [with(".minisig"), with(".sig")]
}

pub const MAX_SIG_BYTES: usize = 64 * 1024;

/// The ID of the key a signature's text says it was made with.
pub fn key_id_of(sig_text: &str) -> Option<[u8; 8]> {
    let line = sig_text.lines().nth(1).and_then(|l| B64.decode(l.trim()).ok()).filter(|b| b.len() == 74)?;
    line[2..10].try_into().ok()
}

/// A GnuPG signature (`tool.tar.gz.sig` beside many downloads): armored text, or a binary
/// OpenPGP signature packet (tag 2, old or new packet format). Not damage, just not minisign.
pub fn is_pgp(bytes: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(64)]);
    if head.trim_start_matches('\u{feff}').trim_start().starts_with("-----BEGIN PGP SIGNATURE-----") {
        return true;
    }
    match bytes.first() {
        Some(&b) if b & 0x80 != 0 => (if b & 0x40 != 0 { b & 0x3F } else { (b >> 2) & 0x0F }) == 2,
        _ => false,
    }
}

/// A signature file's text: minisign's four lines, or base64 of them (a Tauri / VibeFTP `.sig`).
pub fn decode_sig_file(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() > MAX_SIG_BYTES {
        return Err("Too large to be a minisign signature".into());
    }
    let text = String::from_utf8_lossy(bytes);
    let t = text.trim_start_matches('\u{feff}').trim();
    if t.starts_with("untrusted comment:") {
        return Ok(t.to_string());
    }
    let compact: String = t.chars().filter(|c| !c.is_whitespace()).collect();
    match B64.decode(compact).ok().and_then(|b| String::from_utf8(b).ok()) {
        Some(inner) if inner.trim_start().starts_with("untrusted comment:") => Ok(inner.trim().to_string()),
        _ => Err("Not a minisign signature".into()),
    }
}

/// What a signature says about a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Everything checks out.
    Good {
        signer: String,
        vibeware: bool,
        /// From a VibeWare comment: "VibeFTP", "0.1.1".
        product: Option<String>,
        version: Option<String>,
        /// The signed comment, cleaned for showing.
        comment: String,
        timestamp: Option<u64>,
        /// The comment names this file (always so for VibeWare).
        names_file: bool,
    },
    /// The bytes and the comment check out, but the comment names another file: renamed, or a
    /// signature next to the wrong file.
    WrongName { signer: String, signed_for: String },
    /// Signed with the key, but the comment is not one VibeWare's releases carry.
    NotARelease { signer: String, why: String },
    /// Something was changed after signing (or the signature is damaged).
    Tampered { signer: String, why: String },
    /// Made with a key the user has not added.
    UnknownKey { id: String },
    /// Not something VibeVerify can check (legacy signatures, unreadable files).
    Unsupported(String),
}

/// The trusted comment's own signature (Ed25519 over the signature and the comment), by this
/// key. The same function as VibeFTP's updater (`comment_signed`), unchanged.
pub fn comment_signed(public_key: &str, sig_text: &str) -> bool {
    use ed25519_dalek::{Signature as EdSig, Verifier, VerifyingKey};
    let b64 = |s: &str| B64.decode(s.trim()).ok();
    let Some(pk) = b64(public_key).filter(|b| b.len() == 42 && &b[..2] == b"Ed") else { return false };
    let lines: Vec<&str> = sig_text.lines().collect();
    let (Some(sig), Some(comment), Some(global)) = (
        lines.get(1).and_then(|l| b64(l)).filter(|b| b.len() == 74),
        lines.get(2).and_then(|l| l.strip_prefix("trusted comment: ")),
        lines.get(3).and_then(|l| b64(l)).filter(|b| b.len() == 64),
    ) else {
        return false;
    };
    if sig[2..10] != pk[2..10] {
        return false;
    }
    let Ok(key) = VerifyingKey::from_bytes(pk[10..42].try_into().unwrap()) else { return false };
    let mut msg = sig[10..74].to_vec();
    msg.extend_from_slice(comment.as_bytes());
    key.verify(&msg, &EdSig::from_bytes(global[..].try_into().unwrap())).is_ok()
}

/// The fields of a trusted comment (`name:value` separated by tabs). A field that appears twice
/// is no field at all: the release tool never writes one twice, and a reader must not pick.
fn field<'a>(comment: &'a str, k: &str) -> Option<&'a str> {
    let mut found = comment.split('\t').filter_map(|f| f.split_once(':')).filter(|(n, _)| *n == k).map(|(_, v)| v);
    let first = found.next()?;
    if found.next().is_some() { None } else { Some(first) }
}

fn has_field(comment: &str, k: &str) -> bool {
    comment.split('\t').filter_map(|f| f.split_once(':')).any(|(n, _)| n == k)
}

/// The versions VibeFTP's updater reads (its release tool's `version_ok`): x.y.z with optional
/// -pre and +build, no leading v, at most 64 characters.
pub fn version_ok(v: &str) -> bool {
    if v.len() > 64 || !v.chars().all(|c| c.is_ascii_alphanumeric() || ".+-".contains(c)) {
        return false;
    }
    let v = v.split('+').next().unwrap_or("");
    let (core, pre) = v.split_once('-').map_or((v, None), |(c, p)| (c, Some(p)));
    let parts: Vec<&str> = core.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()) && p.parse::<u64>().is_ok())
        && pre.is_none_or(|p| p.split('.').all(|x| !x.is_empty()))
}

/// A trusted comment for the window: its tab-separated fields spaced out, cleaned.
fn show_comment(c: &str) -> String {
    clean(&c.replace('\t', "  "), 200)
}

/// "VibeFTP" from "VibeFTP_0.1.1_x64-setup.exe".
fn product_of(file: &str) -> String {
    let stem = file.split('_').next().unwrap_or(file);
    let stem = stem.split('.').next().unwrap_or(stem);
    clean(stem, 40)
}

/// A signature read and matched to a key, ready to see the file's bytes.
pub struct Prepared {
    key: Key,
    pk: PublicKey,
    sig: Signature,
}

/// Read a signature's text and pick its key from `keys` (VibeWare's first). An `Err` is the
/// outcome already: no key, a legacy signature, an unreadable one, a tampered comment.
pub fn prepare(sig_text: &str, keys: &[Key]) -> Result<Prepared, Outcome> {
    let text = sig_text.trim().to_string();
    let sig = Signature::decode(&text).map_err(|e| match e {
        minisign_verify::Error::UnsupportedAlgorithm => Outcome::Unsupported("The signature uses an algorithm minisign does not have".into()),
        _ => Outcome::Unsupported("The signature file is damaged or not a minisign signature".into()),
    })?;
    // The key ID is the signature line's bytes 2..10.
    let line = text.lines().nth(1).and_then(|l| B64.decode(l.trim()).ok()).filter(|b| b.len() == 74).ok_or_else(|| Outcome::Unsupported("The signature file is damaged".into()))?;
    let id: [u8; 8] = line[2..10].try_into().unwrap();
    let Some(key) = keys.iter().find(|k| k.id == id).cloned() else {
        return Err(Outcome::UnknownKey { id: id_text(&id) });
    };
    if &line[..2] != b"ED" {
        return Err(Outcome::Unsupported("A legacy minisign signature (not prehashed); VibeVerify checks the current kind only, as VibeFTP's updater does".into()));
    }
    let pk = PublicKey::from_base64(&key.line).map_err(|_| Outcome::Unsupported("The key is not valid".into()))?;
    if !comment_signed(&key.line, &text) {
        return Err(Outcome::Tampered { signer: key.name.clone(), why: "The signed comment was changed after signing (or the signature is damaged)".into() });
    }
    Ok(Prepared { key, pk, sig })
}

impl Prepared {
    /// Feed it every byte of the file, then `conclude` with its answer.
    pub fn verifier(&self) -> StreamVerifier<'_> {
        self.pk.verify_stream(&self.sig).expect("prepare checked the key ID and the prehashed kind")
    }

    pub fn signer(&self) -> &str {
        &self.key.name
    }

    /// The outcome, given whether the bytes checked out and the file's actual name.
    pub fn conclude(self, bytes_ok: bool, file_name: &str) -> Outcome {
        let signer = self.key.name.clone();
        if !bytes_ok {
            return Outcome::Tampered { signer, why: "The file is not the one that was signed: its bytes are different".into() };
        }
        let comment = self.sig.trusted_comment();
        let file = field(comment, "file");
        if self.key.vibeware {
            // The release checks, as the updater makes them.
            let Some(file) = file else {
                return Outcome::NotARelease { signer, why: if has_field(comment, "file") { "its signed comment names a file twice" } else { "its signed comment names no file" }.into() };
            };
            if file != file_name {
                return Outcome::WrongName { signer, signed_for: clean(file, 120) };
            }
            // The names the updater saves (updater.rs `check`, the release tool's `check_release`).
            if !file.ends_with("-setup.exe") || !file.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
                return Outcome::NotARelease { signer, why: "its signed file name is not one VibeWare's releases use".into() };
            }
            let Some(version) = field(comment, "version").filter(|v| version_ok(v)) else {
                return Outcome::NotARelease { signer, why: "its signed comment names no readable version".into() };
            };
            return Outcome::Good {
                signer,
                vibeware: true,
                product: Some(product_of(file)),
                version: Some(version.to_string()),
                comment: show_comment(comment),
                timestamp: field(comment, "timestamp").and_then(|t| t.parse().ok()),
                names_file: true,
            };
        }
        if has_field(comment, "file") {
            match file {
                Some(f) if f == file_name => {}
                Some(f) => return Outcome::WrongName { signer, signed_for: clean(f, 120) },
                None => return Outcome::NotARelease { signer, why: "its signed comment names a file twice".into() },
            }
        }
        Outcome::Good {
            signer,
            vibeware: false,
            product: None,
            version: None,
            comment: show_comment(comment),
            timestamp: field(comment, "timestamp").and_then(|t| t.parse().ok()),
            names_file: file.is_some(),
        }
    }

    /// The outcome for a checksum file's own signature (`SHA256SUMS.minisig`). A list is no
    /// release, so VibeWare's release rules (a `*-setup.exe` name and a version) do not apply; the
    /// comment's `file:` must name the list itself instead (in any case), and a VibeWare comment
    /// must have one.
    pub fn conclude_list(self, bytes_ok: bool, list_name: &str) -> Outcome {
        let signer = self.key.name.clone();
        if !bytes_ok {
            return Outcome::Tampered { signer, why: "The checksum file is not the one that was signed: its bytes are different".into() };
        }
        let comment = self.sig.trusted_comment();
        let file = field(comment, "file");
        // Case-blind: the list is found by a name VibeVerify probes or is given (`SHA256SUMS.txt`),
        // which Windows opens whatever the case on disk (`sha256sums.txt`; review RVD4). Only for
        // a list: a file's own signature names it exactly (`conclude`).
        match file {
            Some(f) if f.to_lowercase() == list_name.to_lowercase() => {}
            Some(f) => return Outcome::WrongName { signer, signed_for: clean(f, 120) },
            None if has_field(comment, "file") => return Outcome::NotARelease { signer, why: "its signed comment names a file twice".into() },
            None if self.key.vibeware => return Outcome::NotARelease { signer, why: "its signed comment names no file".into() },
            None => {}
        }
        Outcome::Good {
            signer,
            vibeware: self.key.vibeware,
            product: None,
            version: None,
            comment: show_comment(comment),
            timestamp: field(comment, "timestamp").and_then(|t| t.parse().ok()),
            names_file: file.is_some(),
        }
    }

    /// The whole check on bytes in memory (tests, small files).
    pub fn check(self, data: &[u8], file_name: &str) -> Outcome {
        let ok = {
            let mut v = self.verifier();
            v.update(data);
            v.finalize().is_ok()
        };
        // The updater's own call on the whole payload must agree.
        debug_assert_eq!(ok, self.pk.verify(data, &self.sig, false).is_ok());
        self.conclude(ok, file_name)
    }
}

/// Verify `data` (named `file_name`) against a signature's text with these keys.
pub fn verify(sig_text: &str, keys: &[Key], data: &[u8], file_name: &str) -> Outcome {
    match prepare(sig_text, keys) {
        Ok(p) => p.check(data, file_name),
        Err(o) => o,
    }
}

/// Verify a checksum file's bytes (named `list_name`) against its signature's text: the same key
/// choice, legacy refusal and comment check as a file's, then `conclude_list`.
pub fn verify_list(sig_text: &str, keys: &[Key], data: &[u8], list_name: &str) -> Outcome {
    match prepare(sig_text, keys) {
        Ok(p) => {
            let ok = {
                let mut v = p.verifier();
                v.update(data);
                v.finalize().is_ok()
            };
            p.conclude_list(ok, list_name)
        }
        Err(o) => o,
    }
}
