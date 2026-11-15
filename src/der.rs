//! What the certificate inspector reads in Rust rather than through Windows: PEM armour, a small
//! DER reader, and private keys read down to their public half. Every input here comes from a
//! file someone handed over and may be hostile: nothing slices past a length it was not given,
//! lengths are checked against what is left, and no structure is read recursively. Private key
//! material lives only in `Zeroizing` buffers (wiped when dropped); nothing in this module
//! returns or formats it.

use zeroize::Zeroizing;

/// Why a DER structure could not be read (words for a note, never shown alone).
pub type Bad = &'static str;

/// One DER element: its tag, its contents, and the whole of it (tag and length included).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub body: &'a [u8],
    pub raw: &'a [u8],
}

pub const SEQUENCE: u8 = 0x30;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;

/// The first element of `input` and what follows it. Definite lengths only (DER), at most four
/// length bytes, single-byte tags.
pub fn read(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), Bad> {
    let (&tag, rest) = input.split_first().ok_or("ends early")?;
    if tag & 0x1F == 0x1F {
        return Err("a tag of more than one byte");
    }
    let (&first, rest) = rest.split_first().ok_or("ends early")?;
    let (len, rest) = match first {
        0..=0x7F => (first as usize, rest),
        0x80 => return Err("an indefinite length (not DER)"),
        0x81..=0x84 => {
            let n = (first & 0x7F) as usize;
            if rest.len() < n {
                return Err("ends early");
            }
            let mut len = 0usize;
            for &b in &rest[..n] {
                len = (len << 8) | b as usize;
            }
            (len, &rest[n..])
        }
        _ => return Err("a length too big"),
    };
    if len > rest.len() {
        return Err("a length past its end");
    }
    let header = input.len() - rest.len();
    Ok((Tlv { tag, body: &rest[..len], raw: &input[..header + len] }, &rest[len..]))
}

/// Elements one after another (the contents of a SEQUENCE).
pub struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(body: &'a [u8]) -> Reader<'a> {
        Reader { rest: body }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.rest.first().copied()
    }

    /// The next element, whatever its tag.
    pub fn element(&mut self) -> Result<Tlv<'a>, Bad> {
        let (t, rest) = read(self.rest)?;
        self.rest = rest;
        Ok(t)
    }

    /// The next element, which must have `tag`; its contents.
    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8], Bad> {
        let t = self.element()?;
        if t.tag != tag {
            return Err("an element of another kind than expected");
        }
        Ok(t.body)
    }

    /// The next element when it has `tag` (an optional field); nothing taken otherwise.
    pub fn optional(&mut self, tag: u8) -> Result<Option<&'a [u8]>, Bad> {
        if self.peek_tag() == Some(tag) { self.expect(tag).map(Some) } else { Ok(None) }
    }
}

/// The contents of `input` when it is exactly one element with `tag` (nothing after it).
pub fn whole(input: &[u8], tag: u8) -> Result<&[u8], Bad> {
    let (t, rest) = read(input)?;
    if t.tag != tag {
        return Err("an element of another kind than expected");
    }
    if !rest.is_empty() {
        return Err("bytes after its end");
    }
    Ok(t.body)
}

/// An INTEGER's magnitude without its leading zero bytes (an empty one is refused).
pub fn unsigned(body: &[u8]) -> Result<&[u8], Bad> {
    if body.is_empty() {
        return Err("an empty integer");
    }
    let start = body.iter().position(|&b| b != 0).unwrap_or(body.len() - 1);
    Ok(&body[start..])
}

/// A small INTEGER (a version number).
pub fn small(body: &[u8]) -> Result<u64, Bad> {
    let m = unsigned(body)?;
    if body[0] & 0x80 != 0 {
        return Err("a negative number");
    }
    if m.len() > 8 {
        return Err("a number too big");
    }
    Ok(m.iter().fold(0u64, |a, &b| (a << 8) | b as u64))
}

/// An OBJECT IDENTIFIER's contents as dotted text ("1.2.840.113549.1.1.1").
pub fn oid_text(body: &[u8]) -> Result<String, Bad> {
    if body.is_empty() || body.len() > 64 {
        return Err("an object identifier of no or too many bytes");
    }
    let mut arcs: Vec<u64> = Vec::new();
    let mut v: u64 = 0;
    let mut started = false;
    for &b in body {
        if !started && b == 0x80 {
            return Err("an object identifier not in its shortest form");
        }
        started = true;
        if v > (u64::MAX >> 7) {
            return Err("an object identifier arc too big");
        }
        v = (v << 7) | (b & 0x7F) as u64;
        if b & 0x80 == 0 {
            arcs.push(v);
            v = 0;
            started = false;
        }
    }
    if started {
        return Err("an object identifier cut short");
    }
    let first = arcs[0];
    let (a, b) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut s = format!("{a}.{b}");
    for x in &arcs[1..] {
        s.push('.');
        s.push_str(&x.to_string());
    }
    Ok(s)
}

/// A BIT STRING's bits as bytes (no unused bits allowed: keys and points are whole bytes).
pub fn bits(body: &[u8]) -> Result<&[u8], Bad> {
    match body.split_first() {
        Some((0, rest)) => Ok(rest),
        Some(_) => Err("a bit string that is not whole bytes"),
        None => Err("an empty bit string"),
    }
}

// ---------- PEM ----------

/// One PEM block: its label and its bytes (wiped when dropped: it may be a private key).
pub struct Pem {
    pub label: String,
    pub der: Zeroizing<Vec<u8>>,
    /// `Proc-Type: 4,ENCRYPTED` (OpenSSL's old encrypted keys): the bytes are not DER.
    pub encrypted: bool,
}

impl std::fmt::Debug for Pem {
    /// Never the bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pem({:?}, {} bytes{})", self.label, self.der.len(), if self.encrypted { ", encrypted" } else { "" })
    }
}

/// What a scan of a text for PEM blocks found.
#[derive(Debug, Default)]
pub struct PemScan {
    pub blocks: Vec<Pem>,
    /// Blocks begun but not readable: no END, an END for another label, base64 that is not.
    pub damaged: usize,
    /// Whether the text holds a BEGIN line at all (a file without one is read as binary).
    pub armour: bool,
    /// Blocks past `MAX_BLOCKS`, not read.
    pub over: usize,
}

pub const MAX_BLOCKS: usize = 1000;

/// Every `-----BEGIN X-----` ... `-----END X-----` block in `text`, in order. Lines may end in
/// CRLF or LF and carry spaces around them; a BOM at the start is skipped; text between blocks
/// (OpenSSL's "subject=..." lines, comments) is ignored.
pub fn pem(text: &[u8]) -> PemScan {
    let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
    let mut scan = PemScan::default();
    // The block being read: its label, the base64 so far, header lines allowed yet, encrypted,
    // damaged.
    type Open = (String, Zeroizing<Vec<u8>>, bool, bool, bool);
    let mut open: Option<Open> = None;
    for line in text.split(|&b| b == b'\n') {
        let line = line.trim_ascii();
        if let Some(label) = armour_line(line, b"-----BEGIN ") {
            scan.armour = true;
            if open.take().is_some() {
                scan.damaged += 1; // a BEGIN inside a block: that block never ended
            }
            open = Some((label, Zeroizing::new(Vec::new()), true, false, false));
            continue;
        }
        if let Some(label) = armour_line(line, b"-----END ") {
            if let Some((l, b64, _, encrypted, bad)) = open.take() {
                if l != label || bad {
                    scan.damaged += 1;
                } else if scan.blocks.len() >= MAX_BLOCKS {
                    scan.over += 1;
                } else {
                    match decode64(&b64) {
                        Some(der) if !der.is_empty() => scan.blocks.push(Pem { label: l, der, encrypted }),
                        _ => scan.damaged += 1,
                    }
                }
            }
            continue;
        }
        let Some((_, b64, headers, encrypted, bad)) = open.as_mut() else { continue };
        if line.is_empty() {
            *headers = false; // the blank line after RFC 1421 headers
            continue;
        }
        if *headers && line.contains(&b':') {
            if line.starts_with(b"Proc-Type:") && line.windows(9).any(|w| w == b"ENCRYPTED") {
                *encrypted = true;
            }
            continue;
        }
        *headers = false;
        if line.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b' ' | b'\t')) {
            b64.extend(line.iter().copied().filter(|&b| b != b' ' && b != b'\t'));
        } else {
            *bad = true;
        }
    }
    if open.is_some() {
        scan.damaged += 1;
    }
    scan
}

/// The label of a `-----BEGIN X-----` / `-----END X-----` line (printable ASCII, 1..=64).
fn armour_line(line: &[u8], start: &[u8]) -> Option<String> {
    let inner = line.strip_prefix(start)?.strip_suffix(b"-----")?;
    if inner.is_empty() || inner.len() > 64 || !inner.iter().all(|&b| (0x20..0x7F).contains(&b)) {
        return None;
    }
    Some(String::from_utf8_lossy(inner).into_owned())
}

/// Base64 with or without padding into a wiped buffer.
fn decode64(b64: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    use base64::Engine;
    const E: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new().with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    );
    let mut out = Zeroizing::new(Vec::with_capacity(b64.len() / 4 * 3 + 3));
    E.decode_vec(b64, &mut out).ok()?;
    Some(out)
}

// ---------- public keys ----------

pub const RSA: &str = "1.2.840.113549.1.1.1";
pub const RSA_PSS: &str = "1.2.840.113549.1.1.10";
pub const EC: &str = "1.2.840.10045.2.1";
pub const ED25519: &str = "1.3.101.112";
pub const ED448: &str = "1.3.101.113";

/// A public key, as a certificate holds it or as a private key implies it. Compared by value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PubKey {
    /// Modulus and exponent without leading zeros.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// The curve's OID and the point as encoded (04 x y, or 02/03 x).
    Ec { curve: String, point: Vec<u8> },
    Ed25519([u8; 32]),
    /// Any other algorithm: compared as the bytes it is.
    Other { alg: String, params: Vec<u8>, bits: Vec<u8> },
}

impl PubKey {
    /// From a SubjectPublicKeyInfo's parts: the algorithm's OID, its parameters (DER, may be
    /// empty) and the key's bits.
    pub fn from_spki(alg: &str, params: &[u8], key: &[u8]) -> Result<PubKey, Bad> {
        match alg {
            RSA | RSA_PSS => {
                let mut r = Reader::new(whole(key, SEQUENCE)?);
                let n = unsigned(r.expect(INTEGER)?)?.to_vec();
                let e = unsigned(r.expect(INTEGER)?)?.to_vec();
                Ok(PubKey::Rsa { n, e })
            }
            EC => Ok(PubKey::Ec { curve: oid_text(whole(params, OID)?)?, point: point(key)?.to_vec() }),
            ED25519 => Ok(PubKey::Ed25519(key.try_into().map_err(|_| "an Ed25519 key that is not 32 bytes")?)),
            _ => Ok(PubKey::Other { alg: alg.to_string(), params: params.to_vec(), bits: key.to_vec() }),
        }
    }

    /// From a whole SubjectPublicKeyInfo (DER).
    pub fn from_spki_der(spki: &[u8]) -> Result<PubKey, Bad> {
        let mut r = Reader::new(whole(spki, SEQUENCE)?);
        let mut alg = Reader::new(r.expect(SEQUENCE)?);
        let oid = oid_text(alg.expect(OID)?)?;
        let params = if alg.is_empty() { &[][..] } else { alg.element()?.raw };
        let key = bits(r.expect(BIT_STRING)?)?;
        PubKey::from_spki(&oid, params, key)
    }

    /// Whether two public keys are one key. EC points compare across encodings (compressed
    /// against uncompressed: the same x and the same parity of y).
    pub fn same(&self, other: &PubKey) -> bool {
        match (self, other) {
            (PubKey::Ec { curve: c1, point: p1 }, PubKey::Ec { curve: c2, point: p2 }) => c1 == c2 && same_point(p1, p2),
            (a, b) => a == b,
        }
    }
}

/// An EC point as encoded: 04 x y (uncompressed), 02/03 x (compressed); x and y the same length.
fn point(p: &[u8]) -> Result<&[u8], Bad> {
    match p.first() {
        Some(4) if p.len() >= 3 && p.len() % 2 == 1 => Ok(p),
        Some(2 | 3) if p.len() >= 2 => Ok(p),
        _ => Err("an EC point in no encoding it knows"),
    }
}

fn same_point(a: &[u8], b: &[u8]) -> bool {
    // (x, parity of y) of each.
    let split = |p: &[u8]| -> Option<(Vec<u8>, u8)> {
        match p.first()? {
            4 => {
                let k = (p.len() - 1) / 2;
                Some((p[1..1 + k].to_vec(), p[p.len() - 1] & 1))
            }
            2 | 3 => Some((p[1..].to_vec(), p[0] & 1)),
            _ => None,
        }
    };
    if a.first() == Some(&4) && b.first() == Some(&4) {
        return a == b;
    }
    match (split(a), split(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// An RSA modulus' size in bits.
pub fn bit_len(magnitude: &[u8]) -> usize {
    match magnitude.iter().position(|&b| b != 0) {
        Some(i) => (magnitude.len() - i) * 8 - magnitude[i].leading_zeros() as usize,
        None => 0,
    }
}

/// A curve's name for people: "P-256"; the OID itself when it is not a common one.
pub fn curve_name(oid: &str) -> String {
    match oid {
        "1.2.840.10045.3.1.7" => "P-256".into(),
        "1.3.132.0.34" => "P-384".into(),
        "1.3.132.0.35" => "P-521".into(),
        "1.3.132.0.10" => "secp256k1".into(),
        "1.3.36.3.3.2.8.1.1.7" => "brainpoolP256r1".into(),
        "1.3.36.3.3.2.8.1.1.11" => "brainpoolP384r1".into(),
        "1.3.36.3.3.2.8.1.1.13" => "brainpoolP512r1".into(),
        o => format!("curve {o}"),
    }
}

// ---------- private keys ----------

/// A private key as read, its secret parts in wiped buffers. Only `cert::public_of` looks
/// inside, to prove the parts belong together and to take the public half.
pub enum Secret {
    /// RSA: modulus, exponent and the two primes (for Windows to check them).
    Rsa { n: Vec<u8>, e: Vec<u8>, p: Zeroizing<Vec<u8>>, q: Zeroizing<Vec<u8>> },
    /// EC: the curve, the public point when the file has it, the private scalar.
    Ec { curve: String, point: Option<Vec<u8>>, d: Zeroizing<Vec<u8>> },
    /// Ed25519: the 32-byte seed, on the heap from its first byte (the repo's wiped-buffer idiom,
    /// as RSA's primes and EC's scalar), so a move of the key copies a pointer, and its one buffer
    /// is wiped on drop (RINF-6). Lent by reference, never by value.
    Ed25519 { seed: Zeroizing<Vec<u8>> },
    /// An algorithm VibeVerify does not read keys of (its OID).
    Unknown { alg: String },
}

/// A private key file's key: how it was stored and the secret.
pub struct PrivateKey {
    /// "PKCS #8", "PKCS #1", "SEC 1".
    pub format: &'static str,
    pub secret: Secret,
}

impl std::fmt::Debug for PrivateKey {
    /// Never the secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PrivateKey({}, {})", self.format, self.describe())
    }
}

impl PrivateKey {
    /// "RSA 2048 bits", "EC P-256", "Ed25519".
    pub fn describe(&self) -> String {
        match &self.secret {
            Secret::Rsa { n, .. } => format!("RSA {} bits", bit_len(n)),
            Secret::Ec { curve, .. } => format!("EC {}", curve_name(curve)),
            Secret::Ed25519 { .. } => "Ed25519".into(),
            Secret::Unknown { alg } => format!("algorithm {alg}"),
        }
    }
}

/// PKCS #8 (`PRIVATE KEY`, or a DER key file).
pub fn pkcs8(der: &[u8]) -> Result<PrivateKey, Bad> {
    let mut r = Reader::new(whole(der, SEQUENCE)?);
    if small(r.expect(INTEGER)?)? > 1 {
        return Err("a PKCS #8 version it does not know");
    }
    let mut alg = Reader::new(r.expect(SEQUENCE)?);
    let oid = oid_text(alg.expect(OID)?)?;
    let params = if alg.is_empty() { None } else { Some(alg.element()?) };
    let inner = r.expect(OCTET_STRING)?;
    let secret = match oid.as_str() {
        RSA | RSA_PSS => rsa_secret(inner)?,
        EC => {
            let curve = match params {
                Some(t) if t.tag == OID => Some(oid_text(t.body)?),
                _ => None,
            };
            ec_secret(inner, curve)?
        }
        ED25519 => {
            let bytes = whole(inner, OCTET_STRING)?;
            if bytes.len() != 32 {
                return Err("an Ed25519 key that is not 32 bytes");
            }
            // Decoded straight into the heap buffer that is wiped on drop, never into a plain array
            // or an inline one that moves leave copies of (SEC-Verify-2, RINF-6).
            Secret::Ed25519 { seed: Zeroizing::new(bytes.to_vec()) }
        }
        _ => Secret::Unknown { alg: oid },
    };
    Ok(PrivateKey { format: "PKCS #8", secret })
}

/// PKCS #1 (`RSA PRIVATE KEY`).
pub fn pkcs1(der: &[u8]) -> Result<PrivateKey, Bad> {
    Ok(PrivateKey { format: "PKCS #1", secret: rsa_secret(der)? })
}

/// SEC 1 (`EC PRIVATE KEY`).
pub fn sec1(der: &[u8]) -> Result<PrivateKey, Bad> {
    Ok(PrivateKey { format: "SEC 1", secret: ec_secret(der, None)? })
}

fn rsa_secret(der: &[u8]) -> Result<Secret, Bad> {
    let mut r = Reader::new(whole(der, SEQUENCE)?);
    if small(r.expect(INTEGER)?)? > 1 {
        return Err("an RSA key version it does not know");
    }
    let n = unsigned(r.expect(INTEGER)?)?.to_vec();
    let e = unsigned(r.expect(INTEGER)?)?.to_vec();
    let _d = r.expect(INTEGER)?;
    let p = Zeroizing::new(unsigned(r.expect(INTEGER)?)?.to_vec());
    let q = Zeroizing::new(unsigned(r.expect(INTEGER)?)?.to_vec());
    if bit_len(&n) < 2 || bit_len(&e) < 2 {
        return Err("an RSA key with no modulus or exponent");
    }
    Ok(Secret::Rsa { n, e, p, q })
}

/// ECPrivateKey: version 1, the scalar, [0] the curve (or `curve` from PKCS #8 around it),
/// [1] the public point.
fn ec_secret(der: &[u8], curve: Option<String>) -> Result<Secret, Bad> {
    let mut r = Reader::new(whole(der, SEQUENCE)?);
    if small(r.expect(INTEGER)?)? != 1 {
        return Err("an EC key version it does not know");
    }
    let d = Zeroizing::new(r.expect(OCTET_STRING)?.to_vec());
    let mut own_curve = None;
    let mut pt = None;
    if let Some(p) = r.optional(0xA0)? {
        own_curve = Some(oid_text(whole(p, OID)?)?);
    }
    if let Some(k) = r.optional(0xA1)? {
        pt = Some(point(bits(whole(k, BIT_STRING)?)?)?.to_vec());
    }
    let curve = match (curve, own_curve) {
        (Some(a), Some(b)) if a != b => return Err("an EC key naming two curves"),
        (Some(a), _) | (None, Some(a)) => a,
        (None, None) => return Err("an EC key that names no curve"),
    };
    if d.is_empty() {
        return Err("an EC key with no private part");
    }
    Ok(Secret::Ec { curve, point: pt, d })
}
