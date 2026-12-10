//! A certificate's and a request's fields, read from the DER Windows accepted (`cert.rs` asks
//! Windows first whether it is one at all). Read with `der.rs`, so a hostile file can only be
//! refused, never walk past an end; text in it is untrusted and is cleaned where it is shown.

use crate::der::{self, Bad, PubKey, Reader, BIT_STRING, INTEGER, OCTET_STRING, OID, SEQUENCE};

/// A distinguished name: its attributes in the order the file has them (country first, as a
/// rule), each with its short name ("CN") or OID, and its value as text.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Name {
    pub attrs: Vec<(String, String)>,
}

impl Name {
    /// "CN=www.example.test, O=Example Test AS, C=NO": most specific first, as Windows shows it.
    /// Values with a separator or quote in them are quoted.
    pub fn display(&self) -> String {
        let parts: Vec<String> = self
            .attrs
            .iter()
            .rev()
            .map(|(k, v)| {
                let quote = v.is_empty() || v.contains([',', '+', '"', '=', ';', '\n']) || v.starts_with(' ') || v.ends_with(' ');
                if quote { format!("{k}=\"{}\"", v.replace('"', "\"\"")) } else { format!("{k}={v}") }
            })
            .collect();
        parts.join(", ")
    }

    /// The name people know it by: the last common name, else the organisation, else all of it.
    pub fn short(&self) -> String {
        let last = |k: &str| self.attrs.iter().rev().find(|(a, _)| a == k).map(|(_, v)| v.clone());
        last("CN").or_else(|| last("OU")).or_else(|| last("O")).unwrap_or_else(|| self.display())
    }
}

/// A subject alternative name: its kind ("DNS", "IP", "email"...) and value.
pub type AltName = (&'static str, String);

/// The extensions the inspector shows; each `None` when the certificate does not have it, an
/// error when it has it and it could not be read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Extensions {
    pub names: Option<Result<Vec<AltName>, Bad>>,
    /// Key usage bits as the BIT STRING holds them (first byte, second byte).
    pub key_usage: Option<Result<u16, Bad>>,
    pub ext_key_usage: Option<Result<Vec<String>, Bad>>,
    /// Whether it is a certificate authority, and its path length limit.
    pub ca: Option<Result<(bool, Option<u64>), Bad>>,
}

/// What a certificate or request says about itself.
#[derive(Clone, Debug, PartialEq)]
pub struct Fields {
    /// Certificates only (a request has neither issuer, validity nor serial).
    pub issuer: Option<Name>,
    pub serial: Option<Vec<u8>>,
    /// Seconds since 1970, UTC (negative before it).
    pub not_before: Option<i64>,
    pub not_after: Option<i64>,
    pub subject: Name,
    pub signature_alg: String,
    pub key_alg: String,
    /// The curve of an EC key (OID).
    pub key_curve: Option<String>,
    pub public: Result<PubKey, Bad>,
    /// SubjectPublicKeyInfo, whole (DER): what Windows checks a request's signature with.
    pub spki: Vec<u8>,
    pub ext: Extensions,
}

impl Fields {
    pub fn self_issued(&self) -> bool {
        self.issuer.as_ref().is_some_and(|i| *i == self.subject)
    }

    /// "RSA 2048 bits", "EC P-256", "Ed25519".
    pub fn key_words(&self) -> String {
        match (&self.public, self.key_alg.as_str()) {
            (Ok(PubKey::Rsa { n, .. }), alg) => format!("{} {} bits", if alg == der::RSA_PSS { "RSA-PSS" } else { "RSA" }, der::bit_len(n)),
            (Ok(PubKey::Ec { curve, point }), _) => {
                let bits = (point.len().saturating_sub(1) / if point.first() == Some(&4) { 2 } else { 1 }) * 8;
                format!("EC {} ({bits} bits)", der::curve_name(curve))
            }
            (Ok(PubKey::Ed25519(_)), _) => "Ed25519".into(),
            (_, alg) => key_alg_name(alg),
        }
    }
}

/// A certificate (`Certificate`, RFC 5280).
pub fn certificate(der: &[u8]) -> Result<Fields, Bad> {
    let mut c = Reader::new(der::whole(der, SEQUENCE)?);
    let mut t = Reader::new(c.expect(SEQUENCE)?);
    let outer_sig = algorithm(c.expect(SEQUENCE)?)?.0;
    let _version = t.optional(0xA0)?;
    let serial = t.expect(INTEGER)?.to_vec();
    let inner_sig = algorithm(t.expect(SEQUENCE)?)?.0;
    if inner_sig != outer_sig {
        return Err("a certificate naming two signature algorithms");
    }
    let issuer = name(t.expect(SEQUENCE)?)?;
    let mut v = Reader::new(t.expect(SEQUENCE)?);
    let not_before = time(v.element()?)?;
    let not_after = time(v.element()?)?;
    let subject = name(t.expect(SEQUENCE)?)?;
    let spki = t.element()?;
    if spki.tag != SEQUENCE {
        return Err("no public key where it belongs");
    }
    let _ = t.optional(0x81)?;
    let _ = t.optional(0x82)?;
    let ext = match t.optional(0xA3)? {
        Some(e) => extensions(der::whole(e, SEQUENCE)?)?,
        None => Extensions::default(),
    };
    let (key_alg, key_curve, public) = key_info(spki.raw)?;
    Ok(Fields { issuer: Some(issuer), serial: Some(serial), not_before: Some(not_before), not_after: Some(not_after), subject, signature_alg: outer_sig, key_alg, key_curve, public, spki: spki.raw.to_vec(), ext })
}

/// A certificate request (`CertificationRequest`, PKCS #10): its subject, key, and the
/// extensions it asks for.
pub fn request(der: &[u8]) -> Result<Fields, Bad> {
    let mut c = Reader::new(der::whole(der, SEQUENCE)?);
    let mut t = Reader::new(c.expect(SEQUENCE)?);
    let signature_alg = algorithm(c.expect(SEQUENCE)?)?.0;
    der::bits(c.expect(BIT_STRING)?)?;
    if der::small(t.expect(INTEGER)?)? != 0 {
        return Err("a request version it does not know");
    }
    let subject = name(t.expect(SEQUENCE)?)?;
    let spki = t.element()?;
    if spki.tag != SEQUENCE {
        return Err("no public key where it belongs");
    }
    let mut ext = Extensions::default();
    if let Some(attrs) = t.optional(0xA0)? {
        let mut a = Reader::new(attrs);
        while !a.is_empty() {
            let mut attr = Reader::new(a.expect(SEQUENCE)?);
            let oid = der::oid_text(attr.expect(OID)?)?;
            let mut values = Reader::new(attr.expect(0x31)?);
            // extensionRequest (PKCS #9): one value, the extensions.
            if oid == "1.2.840.113549.1.9.14" {
                ext = extensions(values.expect(SEQUENCE)?)?;
            }
        }
    }
    let (key_alg, key_curve, public) = key_info(spki.raw)?;
    Ok(Fields { issuer: None, serial: None, not_before: None, not_after: None, subject, signature_alg, key_alg, key_curve, public, spki: spki.raw.to_vec(), ext })
}

/// An AlgorithmIdentifier's OID and parameters (DER, empty when absent).
fn algorithm(body: &[u8]) -> Result<(String, &[u8]), Bad> {
    let mut r = Reader::new(body);
    let oid = der::oid_text(r.expect(OID)?)?;
    let params = if r.is_empty() { &[][..] } else { r.element()?.raw };
    Ok((oid, params))
}

/// A SubjectPublicKeyInfo's algorithm OID, its curve (EC), and the key as far as it reads.
type KeyInfo = (String, Option<String>, Result<PubKey, Bad>);

fn key_info(spki: &[u8]) -> Result<KeyInfo, Bad> {
    let mut r = Reader::new(der::whole(spki, SEQUENCE)?);
    let (alg, params) = algorithm(r.expect(SEQUENCE)?)?;
    let key = r.expect(BIT_STRING)?;
    let curve = if alg == der::EC { der::whole(params, OID).ok().and_then(|o| der::oid_text(o).ok()) } else { None };
    let public = der::bits(key).and_then(|k| PubKey::from_spki(&alg, params, k));
    Ok((alg, curve, public))
}

/// A Name (a SEQUENCE of SETs of type and value).
pub fn name(body: &[u8]) -> Result<Name, Bad> {
    let mut out = Name::default();
    let mut r = Reader::new(body);
    while !r.is_empty() {
        let mut set = Reader::new(r.expect(0x31)?);
        while !set.is_empty() {
            let mut atv = Reader::new(set.expect(SEQUENCE)?);
            let oid = der::oid_text(atv.expect(OID)?)?;
            let value = text(atv.element()?)?;
            out.attrs.push((attr_name(&oid), value));
        }
    }
    Ok(out)
}

/// A directory string as text. Kinds it cannot read show as `#` and their hex (RFC 4514).
pub fn text(t: der::Tlv<'_>) -> Result<String, Bad> {
    let b = t.body;
    Ok(match t.tag {
        0x0C => String::from_utf8_lossy(b).into_owned(),
        // Printable, IA5String, Visible, Numeric, Teletex: ASCII as a rule; any other byte as Latin-1.
        0x13 | 0x16 | 0x1A | 0x12 | 0x14 => b.iter().map(|&c| c as char).collect(),
        0x1E => {
            if !b.len().is_multiple_of(2) {
                return Err("a BMPString of an odd length");
            }
            let units: Vec<u16> = b.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&units)
        }
        0x1C => {
            if !b.len().is_multiple_of(4) {
                return Err("a UniversalString of a length not in fours");
            }
            b.chunks(4).map(|c| char::from_u32(u32::from_be_bytes([c[0], c[1], c[2], c[3]])).unwrap_or('\u{FFFD}')).collect()
        }
        _ => format!("#{}", crate::hash::hex(&t.raw[..t.raw.len().min(64)])),
    })
}

/// "CN", "O"...; the OID itself for kinds without a short name.
fn attr_name(oid: &str) -> String {
    match oid {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "STREET",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.5" => "SERIALNUMBER",
        "2.5.4.4" => "SN",
        "2.5.4.42" => "G",
        "2.5.4.12" => "T",
        "2.5.4.17" => "PostalCode",
        "2.5.4.97" => "OrganizationIdentifier",
        "1.2.840.113549.1.9.1" => "E",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        o => return o.to_string(),
    }
    .into()
}

/// UTCTime or GeneralizedTime (in Z) as seconds since 1970.
pub fn time(t: der::Tlv<'_>) -> Result<i64, Bad> {
    let s = t.body;
    let digits = |r: std::ops::Range<usize>| -> Result<i64, Bad> {
        let part = s.get(r).ok_or("a time cut short")?;
        if !part.iter().all(u8::is_ascii_digit) {
            return Err("a time with a character that is not a digit");
        }
        Ok(part.iter().fold(0i64, |a, &d| a * 10 + (d - b'0') as i64))
    };
    let (year, rest) = match (t.tag, s.len()) {
        (0x17, 13) => {
            let y = digits(0..2)?;
            (if y < 50 { 2000 + y } else { 1900 + y }, 2)
        }
        (0x18, 15) => (digits(0..4)?, 4),
        (0x17 | 0x18, _) => return Err("a time in a shape DER does not allow"),
        _ => return Err("no time where one belongs"),
    };
    if s.last() != Some(&b'Z') {
        return Err("a time not in UTC");
    }
    let (mo, d, h, mi, se) = (digits(rest..rest + 2)?, digits(rest + 2..rest + 4)?, digits(rest + 4..rest + 6)?, digits(rest + 6..rest + 8)?, digits(rest + 8..rest + 10)?);
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&mo) || d < 1 || d > days_in[(mo - 1) as usize] || h > 23 || mi > 59 || se > 60 {
        return Err("a time that is no date");
    }
    Ok(days_from_civil(year, mo, d) * 86_400 + h * 3600 + mi * 60 + se.min(59))
}

/// Days since 1970-01-01 (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn extensions(body: &[u8]) -> Result<Extensions, Bad> {
    let mut out = Extensions::default();
    let mut r = Reader::new(body);
    while !r.is_empty() {
        let mut e = Reader::new(r.expect(SEQUENCE)?);
        let oid = der::oid_text(e.expect(OID)?)?;
        let _critical = e.optional(0x01)?;
        let value = e.expect(OCTET_STRING)?;
        // A second copy of an extension makes the certificate invalid; the first is shown.
        match oid.as_str() {
            "2.5.29.17" if out.names.is_none() => out.names = Some(alt_names(value)),
            "2.5.29.15" if out.key_usage.is_none() => out.key_usage = Some(key_usage(value)),
            "2.5.29.37" if out.ext_key_usage.is_none() => out.ext_key_usage = Some(ext_key_usage(value)),
            "2.5.29.19" if out.ca.is_none() => out.ca = Some(basic_constraints(value)),
            _ => {}
        }
    }
    Ok(out)
}

fn alt_names(value: &[u8]) -> Result<Vec<AltName>, Bad> {
    let mut out = Vec::new();
    let mut r = Reader::new(der::whole(value, SEQUENCE)?);
    while !r.is_empty() {
        let g = r.element()?;
        let latin = |b: &[u8]| b.iter().map(|&c| c as char).collect::<String>();
        out.push(match g.tag {
            0x82 => ("DNS", latin(g.body)),
            0x87 => ("IP", ip(g.body)),
            0x81 => ("email", latin(g.body)),
            0x86 => ("URI", latin(g.body)),
            0xA4 => ("directory", name(der::whole(g.body, SEQUENCE)?)?.display()),
            0x88 => ("registered ID", der::oid_text(g.body)?),
            0xA0 => {
                let mut o = Reader::new(g.body);
                let oid = der::oid_text(o.expect(OID)?)?;
                let v = o.expect(0xA0)?;
                if oid == "1.3.6.1.4.1.311.20.2.3" {
                    let (t, _) = der::read(v)?;
                    ("UPN", text(t)?)
                } else {
                    ("other name", oid)
                }
            }
            _ => ("other", format!("a name of kind {}", g.tag & 0x1F)),
        });
    }
    Ok(out)
}

/// An IPv4 or IPv6 address; any other length as hex (name constraints hold address and mask).
fn ip(b: &[u8]) -> String {
    match b.len() {
        4 => std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string(),
        16 => std::net::Ipv6Addr::from(<[u8; 16]>::try_from(b).unwrap_or([0; 16])).to_string(),
        _ => crate::hash::hex(b),
    }
}

fn key_usage(value: &[u8]) -> Result<u16, Bad> {
    let b = der::whole(value, BIT_STRING)?;
    let (&unused, bytes) = b.split_first().ok_or("an empty bit string")?;
    if unused > 7 || (bytes.is_empty() && unused != 0) {
        return Err("a bit string with a wrong count of unused bits");
    }
    let first = bytes.first().copied().unwrap_or(0) as u16;
    let second = bytes.get(1).copied().unwrap_or(0) as u16;
    Ok(first << 8 | second)
}

/// Key usage in words, in the bits' order.
pub fn key_usage_words(bits: u16) -> Vec<&'static str> {
    const NAMES: [&str; 9] = ["Digital signature", "Non-repudiation", "Key encipherment", "Data encipherment", "Key agreement", "Certificate signing", "CRL signing", "Encipher only", "Decipher only"];
    (0..9).filter(|i| bits & (0x8000 >> i) != 0).map(|i| NAMES[i]).collect()
}

fn ext_key_usage(value: &[u8]) -> Result<Vec<String>, Bad> {
    let mut r = Reader::new(der::whole(value, SEQUENCE)?);
    let mut out = Vec::new();
    while !r.is_empty() {
        out.push(der::oid_text(r.expect(OID)?)?);
    }
    Ok(out)
}

fn basic_constraints(value: &[u8]) -> Result<(bool, Option<u64>), Bad> {
    let mut r = Reader::new(der::whole(value, SEQUENCE)?);
    let ca = match r.optional(0x01)? {
        Some([b]) => *b != 0,
        Some(_) => return Err("a boolean that is not one byte"),
        None => false,
    };
    let path = match r.optional(INTEGER)? {
        Some(i) => Some(der::small(i)?),
        None => None,
    };
    Ok((ca, path))
}

/// An extended key usage's name; the OID for those without one.
pub fn eku_name(oid: &str) -> String {
    match oid {
        "1.3.6.1.5.5.7.3.1" => "Server authentication",
        "1.3.6.1.5.5.7.3.2" => "Client authentication",
        "1.3.6.1.5.5.7.3.3" => "Code signing",
        "1.3.6.1.5.5.7.3.4" => "Email protection",
        "1.3.6.1.5.5.7.3.8" => "Time stamping",
        "1.3.6.1.5.5.7.3.9" => "OCSP signing",
        "1.3.6.1.5.5.7.3.17" => "IPsec IKE",
        "2.5.29.37.0" => "Any purpose",
        "1.3.6.1.4.1.311.20.2.2" => "Smart card logon",
        "1.3.6.1.4.1.311.10.3.12" => "Document signing",
        "1.3.6.1.4.1.311.10.3.4" => "Encrypting file system",
        "1.3.6.1.4.1.311.61.1.1" => "Kernel mode code signing",
        o => return o.to_string(),
    }
    .into()
}

/// A signature algorithm's name, and whether it is weak (SHA-1, MD5, MD2).
pub fn signature_name(oid: &str) -> (String, bool) {
    let (n, weak) = match oid {
        "1.2.840.113549.1.1.11" => ("RSA with SHA-256", false),
        "1.2.840.113549.1.1.12" => ("RSA with SHA-384", false),
        "1.2.840.113549.1.1.13" => ("RSA with SHA-512", false),
        "1.2.840.113549.1.1.14" => ("RSA with SHA-224", false),
        "1.2.840.113549.1.1.10" => ("RSA-PSS", false),
        "1.2.840.113549.1.1.5" => ("RSA with SHA-1", true),
        "1.2.840.113549.1.1.4" => ("RSA with MD5", true),
        "1.2.840.113549.1.1.2" => ("RSA with MD2", true),
        "1.2.840.10045.4.3.2" => ("ECDSA with SHA-256", false),
        "1.2.840.10045.4.3.3" => ("ECDSA with SHA-384", false),
        "1.2.840.10045.4.3.4" => ("ECDSA with SHA-512", false),
        "1.2.840.10045.4.3.1" => ("ECDSA with SHA-224", false),
        "1.2.840.10045.4.1" => ("ECDSA with SHA-1", true),
        "1.3.101.112" => ("Ed25519", false),
        "1.3.101.113" => ("Ed448", false),
        "1.2.840.10040.4.3" => ("DSA with SHA-1", true),
        "2.16.840.1.101.3.4.3.2" => ("DSA with SHA-256", false),
        o => return (format!("algorithm {o}"), false),
    };
    (n.into(), weak)
}

/// A key algorithm's name (for keys whose size it does not read).
pub fn key_alg_name(oid: &str) -> String {
    match oid {
        der::RSA => "RSA".into(),
        der::RSA_PSS => "RSA-PSS".into(),
        der::EC => "EC".into(),
        der::ED25519 => "Ed25519".into(),
        der::ED448 => "Ed448".into(),
        "1.3.101.110" => "X25519".into(),
        "1.3.101.111" => "X448".into(),
        "1.2.840.10040.4.1" => "DSA".into(),
        o => format!("algorithm {o}"),
    }
}
