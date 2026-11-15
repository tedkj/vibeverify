//! What a hash is expected to be: a value pasted by the user (in whatever shape a web page or a
//! terminal gave it) or the lines of a checksum file (GNU `sha256sum`, BSD `shasum --tag`, with
//! a BOM, CRLF, comments, `*` binary markers, or PowerShell's UTF-16). Nothing here touches the
//! disk; text from outside is never trusted: hostile lines are skipped with a reason, never
//! guessed at.

use crate::hash::Algo;

/// An expected digest: the algorithm (known from the value's length or a label) and lowercase hex.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    pub algo: Algo,
    pub hex: String,
}

/// What a pasted text turned out to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pasted {
    Empty,
    /// A value; `named` when it came from a checksum line that names a file.
    Value { expected: Expected, named: Option<String> },
    /// Not a usable hash, and why (in words for the window).
    Invalid(String),
}

const LENGTHS: &str = "MD5 has 32 hex characters, SHA-1 40, SHA-256 64, SHA-512 128";

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Characters people put between hex digits when they show a hash: spaces, colons, dashes.
fn squeeze(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace() && !matches!(c, ':' | '-' | '_')).collect()
}

/// A label in front of a value: "sha256:", "SHA-256 =", "MD5 hash:", "sha512-" (SRI).
/// Returns the algorithm and the rest.
fn split_label(t: &str) -> Option<(Algo, &str)> {
    let lower = t.to_ascii_lowercase();
    for (label, algo) in [
        ("sha-256", Algo::Sha256),
        ("sha256", Algo::Sha256),
        ("sha-512", Algo::Sha512),
        ("sha512", Algo::Sha512),
        ("sha-1", Algo::Sha1),
        ("sha1", Algo::Sha1),
        ("md5", Algo::Md5),
    ] {
        if lower.starts_with(label) {
            let rest = &t[label.len()..];
            let rest = rest.trim_start();
            let rest = rest.strip_prefix("hash").map(str::trim_start).unwrap_or(rest);
            let rest = rest.strip_prefix("checksum").map(str::trim_start).unwrap_or(rest);
            let rest = rest.strip_prefix("sum").map(str::trim_start).unwrap_or(rest);
            let rest = rest.strip_prefix([':', '=', '-']).unwrap_or(rest);
            return Some((algo, rest.trim()));
        }
    }
    None
}

/// Standard base64 (with or without padding) to bytes, for SRI values ("sha256-<base64>").
fn base64(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let e = base64::engine::general_purpose::STANDARD;
    let t = s.trim_end_matches('=');
    let padded = format!("{t}{}", "=".repeat((4 - t.len() % 4) % 4));
    e.decode(padded).ok()
}

/// Why a text is not one value on its own: `Hard` when it plainly is one but wrong (a label that
/// disagrees with the length): nothing else is then tried.
enum NotSingle {
    Soft(String),
    Hard(String),
}

/// One value on its own: hex (grouped with spaces or colons, any case), optionally labelled.
fn single(text: &str) -> Result<Expected, NotSingle> {
    let t = text.trim();
    let (label, rest) = match split_label(t) {
        Some((a, r)) => (Some(a), r),
        None => (None, t),
    };
    // Two whole values side by side (one per line, say) are two values, not one long one.
    // A labelled value wrapped across lines (a SHA-512 in two lines of 64) is still that one value.
    // Joined by a colon, dash or underscore too (`<md5>:<md5>`, audit VEA-8); the `ab:cd:...`
    // fingerprint form has runs of two, no hash's length.
    let h = squeeze(rest);
    let whole = rest.split(|c: char| c.is_whitespace() || matches!(c, ':' | '-' | '_')).filter(|w| is_hex(w) && Algo::from_hex_len(w.len()).is_some()).count();
    if whole >= 2 && !label.is_some_and(|a| is_hex(&h) && h.len() == a.hex_len()) {
        return Err(NotSingle::Soft("Several values".into()));
    }
    // SRI ("sha256-" then base64 of the digest), when it is not hex.
    if let Some(a) = label.filter(|_| !is_hex(&h))
        && let Some(b) = base64(rest.trim()).filter(|b| b.len() == a.len())
    {
        return Ok(Expected { algo: a, hex: crate::hash::hex(&b) });
    }
    if h.is_empty() {
        return Err(NotSingle::Soft("Nothing after the algorithm's name".into()));
    }
    if !is_hex(&h) {
        return Err(NotSingle::Soft("Not a hash: only the digits 0-9 and letters a-f make one".into()));
    }
    let Some(algo) = Algo::from_hex_len(h.len()) else {
        return Err(NotSingle::Soft(format!("{} hex characters is not the length of a hash VibeVerify knows ({LENGTHS})", h.len())));
    };
    if let Some(l) = label.filter(|l| *l != algo) {
        let art = if l == Algo::Md5 { "An" } else { "A" };
        return Err(NotSingle::Hard(format!("{art} {} has {} hex characters; this has {}", l.name(), l.hex_len(), h.len())));
    }
    Ok(Expected { algo, hex: h.to_ascii_lowercase() })
}

/// "an MD5", "a SHA-256".
pub fn article(a: Algo) -> String {
    format!("{} {}", if a == Algo::Md5 { "an" } else { "a" }, a.name())
}

/// The file name part of a checksum line's path ("dist/VibeFTP.exe" -> "VibeFTP.exe").
pub fn base_name(name: &str) -> &str {
    name.rsplit(['/', '\\']).next().unwrap_or(name)
}

/// Read what the user pasted. `file` is the name of the file being checked: a pasted list of
/// several lines is searched for its line.
pub fn parse_pasted(text: &str, file: Option<&str>) -> Pasted {
    let t = text.trim().trim_start_matches('\u{feff}');
    if t.is_empty() {
        return Pasted::Empty;
    }
    if t.len() > 1 << 20 {
        return Pasted::Invalid("That is far too long to be a hash".into());
    }
    let first_err = match single(t) {
        Ok(e) => return Pasted::Value { expected: e, named: None },
        Err(NotSingle::Hard(e)) => return Pasted::Invalid(e),
        Err(NotSingle::Soft(e)) => e,
    };
    // Every run of hex in the text that has a hash's length, each value once.
    let mut found: Vec<Expected> = Vec::new();
    for run in t.split(|c: char| !c.is_ascii_hexdigit()) {
        if let Some(algo) = Algo::from_hex_len(run.len()) {
            let e = Expected { algo, hex: run.to_ascii_lowercase() };
            if !found.contains(&e) {
                found.push(e);
            }
        }
    }
    // Checksum lines.
    let sums = parse_text(t, None);
    let named = sums.entries.iter().filter(|e| !e.name.is_empty()).count();
    if (sums.entries.len() > 1 && named > 0) || (sums.entries.len() == 1 && found.len() <= 1) {
        let pick: Vec<&Entry> = if sums.entries.len() == 1 {
            sums.entries.iter().collect()
        } else {
            match file {
                Some(f) => sums.entries.iter().filter(|e| base_name(&e.name).eq_ignore_ascii_case(f)).collect(),
                None => Vec::new(),
            }
        };
        return match pick.as_slice() {
            [e] => Pasted::Value { expected: Expected { algo: e.algo, hex: e.hex.clone() }, named: (!e.name.is_empty()).then(|| e.name.clone()) },
            [] => Pasted::Invalid(match file {
                Some(f) => format!("The pasted list has {} hashes, none of them for {f}", sums.entries.len()),
                None => format!("The pasted list has {} hashes; open the file first, then paste", sums.entries.len()),
            }),
            _ => Pasted::Invalid(format!("The pasted list has more than one hash for {}", file.unwrap_or("this file"))),
        };
    }
    // Anything else (certutil's three lines, a sentence around the value): the one value in it.
    match found.len() {
        1 => Pasted::Value { expected: found.remove(0), named: None },
        0 => Pasted::Invalid(first_err),
        n => Pasted::Invalid(format!("The pasted text holds {n} different hashes; paste just the one, on one line")),
    }
}

/// How a computed digest compares with what was expected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Compared {
    pub matches: bool,
    /// Character positions (0-based) where the two differ.
    pub differ: Vec<usize>,
}

pub fn compare(expected: &Expected, actual_hex: &str) -> Compared {
    let a = actual_hex.to_ascii_lowercase();
    let e = &expected.hex;
    let n = a.len().max(e.len());
    let differ: Vec<usize> = (0..n).filter(|&i| a.as_bytes().get(i) != e.as_bytes().get(i)).collect();
    Compared { matches: differ.is_empty() && a.len() == e.len(), differ }
}

/// A line under a value marking where it differs: `^` under each differing character.
pub fn markers(len: usize, differ: &[usize]) -> String {
    (0..len).map(|i| if differ.contains(&i) { '^' } else { ' ' }).collect::<String>().trim_end().to_string()
}

// ---------- checksum files ----------

/// One line of a checksum file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub algo: Algo,
    pub hex: String,
    /// The path as written ("dist/a.exe"); empty for a file holding just a hash.
    pub name: String,
    /// GNU's `*`: read in binary mode (the same bytes on Windows; kept for writing it back).
    pub binary: bool,
    /// 1-based line number.
    pub line: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sums {
    pub entries: Vec<Entry>,
    /// Lines that were neither a checksum, a comment nor blank: (line number, why), the first
    /// `MAX_SKIPPED` of them; `skipped_count` counts them all (IN-VibeVerify-1: a 64 MiB file of
    /// junk lines kept one reason per line, gigabytes).
    pub skipped: Vec<(usize, String)>,
    pub skipped_count: usize,
}

impl Sums {
    /// A line left out, with why: its reason kept while there is room, always counted.
    fn skip(&mut self, line: usize, why: String) {
        self.skipped_count += 1;
        if self.skipped.len() < MAX_SKIPPED {
            self.skipped.push((line, why));
        }
    }
}

/// How many reasons for left-out lines are kept (the window and `--check` show these, then
/// "and N more").
pub const MAX_SKIPPED: usize = 50;

pub const MAX_SUMS_BYTES: usize = 64 << 20;
const MAX_LINE: usize = 32 * 1024;
pub const MAX_ENTRIES: usize = 1_000_000;

/// Bytes of a checksum file to text: UTF-8 (BOM or not), or UTF-16 with its BOM (Windows
/// PowerShell's `>` writes that). Bytes that are not valid UTF-8 become U+FFFD; lines with them
/// in a name are refused later.
pub fn decode(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(rest).into_owned();
    }
    let utf16 = |rest: &[u8], le: bool| {
        let units: Vec<u16> = rest.as_chunks::<2>().0.iter().map(|&c| if le { u16::from_le_bytes(c) } else { u16::from_be_bytes(c) }).collect();
        String::from_utf16_lossy(&units)
    };
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        return utf16(rest, true);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        return utf16(rest, false);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// Parse a checksum file's bytes. `hint`: the algorithm its name says (`SHA256SUMS`, `x.md5`);
/// lines of another length are then skipped, as `sha256sum -c` would refuse them.
pub fn parse_sums(bytes: &[u8], hint: Option<Algo>) -> Result<Sums, String> {
    if bytes.len() > MAX_SUMS_BYTES {
        return Err(format!("Too large for a checksum file ({} MB)", bytes.len() >> 20));
    }
    let s = parse_text(&decode(bytes), hint);
    if s.entries.len() > MAX_ENTRIES {
        return Err(format!("More than {MAX_ENTRIES} lines"));
    }
    Ok(s)
}

/// GNU's escaped names: a line starting with `\` has `\\` for a backslash and `\n` for a newline.
fn unescape(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next()? {
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn name_problem(name: &str) -> Option<&'static str> {
    if name.contains('\u{fffd}') {
        return Some("its file name is not readable text");
    }
    if name.chars().any(|c| c.is_control()) {
        return Some("its file name holds control characters");
    }
    None
}

pub fn parse_text(text: &str, hint: Option<Algo>) -> Sums {
    let mut out = Sums::default();
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    // A PGP clearsigned list (Debian's, many projects'): its armour and signature are not lines
    // of the list. VibeVerify does not check PGP signatures (spec: out of scope).
    let mut in_header = false;
    let mut in_signature = false;
    for (i, raw) in text.split('\n').enumerate() {
        let n = i + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let t = line.trim();
        if t == "-----BEGIN PGP SIGNED MESSAGE-----" {
            in_header = true;
            continue;
        }
        if in_header {
            in_header = !t.is_empty();
            continue;
        }
        if t == "-----BEGIN PGP SIGNATURE-----" {
            in_signature = true;
            continue;
        }
        if in_signature {
            in_signature = t != "-----END PGP SIGNATURE-----";
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if line.len() > MAX_LINE {
            out.skip(n, "the line is too long".into());
            continue;
        }
        if line.contains('\0') {
            out.skip(n, "the line holds a NUL character".into());
            continue;
        }
        if out.entries.len() > MAX_ENTRIES {
            break;
        }
        match parse_line(line, hint) {
            Ok(Some(e)) => out.entries.push(Entry { line: n, ..e }),
            Ok(None) => {}
            Err(why) => out.skip(n, why),
        }
    }
    out
}

fn parse_line(line: &str, hint: Option<Algo>) -> Result<Option<Entry>, String> {
    // BSD: "SHA256 (name) = hex"; the name may hold ") = ", so the value is after the last one.
    if let Some(open) = line.find(" (").or_else(|| line.find('(')) {
        let label = &line[..open];
        if let Some(algo) = Algo::from_label(label.trim()).filter(|_| !label.trim().is_empty()) {
            let after = line[open..].trim_start_matches(' ');
            let after = after.strip_prefix('(').unwrap_or(after);
            let Some(close) = after.rfind(')') else { return Err("a BSD line without its closing bracket".into()) };
            let name = &after[..close];
            let value = after[close + 1..].trim_start();
            let Some(value) = value.strip_prefix('=') else { return Err("a BSD line without = before the hash".into()) };
            let hex = value.trim();
            if !is_hex(hex) || hex.len() != algo.hex_len() {
                return Err(format!("not a {} value", algo.name()));
            }
            if let Some(h) = hint.filter(|h| *h != algo) {
                return Err(format!("{} line in a {} list", article(algo), h.name()));
            }
            if let Some(p) = name_problem(name) {
                return Err(p.into());
            }
            return Ok(Some(Entry { algo, hex: hex.to_ascii_lowercase(), name: name.to_string(), binary: false, line: 0 }));
        }
    }
    // GNU: "hex  name" or "hex *name"; "\hex  name" for escaped names. Leniently, any run of
    // whitespace between (some tools write one space). A line that is only a hash names no file.
    let (escaped, body) = match line.strip_prefix('\\') {
        Some(rest) => (true, rest),
        None => (false, line),
    };
    let body = if escaped { body } else { body.trim_start() };
    let hex_end = body.find(|c: char| !c.is_ascii_hexdigit()).unwrap_or(body.len());
    let hex = &body[..hex_end];
    let rest = &body[hex_end..];
    if hex.is_empty() || (!rest.is_empty() && !rest.starts_with([' ', '\t'])) {
        return Err("not a checksum line".into());
    }
    let Some(algo) = Algo::from_hex_len(hex.len()) else {
        return Err(format!("{} hex characters is not a hash length VibeVerify knows", hex.len()));
    };
    if let Some(h) = hint.filter(|h| *h != algo) {
        return Err(format!("{} value in a {} list", article(algo), h.name()));
    }
    // Exactly one separator character, then the mode: ' ' text or '*' binary (GNU), then the
    // name. Lenient form: more whitespace before the name.
    let after = &rest[rest.len().min(1)..];
    let (binary, name) = if let Some(n) = after.strip_prefix('*') {
        (true, n)
    } else if let Some(n) = after.strip_prefix(' ').or_else(|| after.strip_prefix('\t')) {
        (false, n)
    } else {
        (false, after)
    };
    let name = if name.is_empty() && !after.is_empty() { after.trim() } else { name };
    let name = if escaped { unescape(name).ok_or("a badly escaped file name")? } else { name.to_string() };
    if let Some(p) = name_problem(&name) {
        return Err(p.into());
    }
    Ok(Some(Entry { algo, hex: hex.to_ascii_lowercase(), name, binary, line: 0 }))
}
