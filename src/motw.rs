//! Where a file came from: the Mark of the Web, the `Zone.Identifier` stream browsers and mail
//! clients attach to downloads ("[ZoneTransfer] ZoneId=3 ReferrerUrl=... HostUrl=..."). Read
//! only, never written or removed. Its text came from a web page's world: control characters
//! are stripped and lengths capped before anything is shown.

use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mark {
    pub zone: Option<u32>,
    pub host_url: Option<String>,
    pub referrer_url: Option<String>,
}

impl Mark {
    /// "Internet", "Local intranet"...
    pub fn zone_name(&self) -> Option<&'static str> {
        Some(match self.zone? {
            0 => "This computer",
            1 => "Local intranet",
            2 => "Trusted sites",
            3 => "Internet",
            4 => "Restricted sites",
            _ => "Unknown zone",
        })
    }
}

pub const MAX_STREAM: u64 = 64 * 1024;
const MAX_URL: usize = 2048;

/// The stream's path: `<file>:Zone.Identifier`.
pub fn stream_path(file: &Path) -> PathBuf {
    let mut s = file.as_os_str().to_os_string();
    s.push(":Zone.Identifier");
    PathBuf::from(s)
}

/// The mark on `file`: `Ok(None)` when it has none (or its volume holds no streams), `Err(why)`
/// when there may be one that could not be read now (a browser still writing it, access
/// denied): unknown, never "no mark". Blocking: call it off the UI thread.
pub fn read(file: &Path) -> Result<Option<Mark>, String> {
    use std::io::Read;
    let f = match std::fs::File::open(stream_path(file)) {
        Ok(f) => f,
        Err(e) if crate::host::stream_absent(&e) => return Ok(None),
        Err(e) => return Err(crate::host::io_words(&e)),
    };
    let mut bytes = Vec::new();
    f.take(MAX_STREAM).read_to_end(&mut bytes).map_err(|e| crate::host::io_words(&e))?;
    Ok(parse(&bytes))
}

/// An address as shown: scheme, host and path. User info, query and fragment are dropped:
/// pre-signed download links carry live tokens there (`X-Amz-Signature=`, `token=`, `?jwt=`),
/// and the address is on screen and in `--check` output, which may go to a file or a log
/// (SEC-Verify-3; the cut VibeRepos makes in `remote.rs`).
fn without_secrets(v: &str) -> String {
    let v = v.split(['?', '#']).next().unwrap_or("");
    match v.split_once("://") {
        Some((scheme, rest)) => {
            let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
            let host = authority.rsplit('@').next().unwrap_or(authority);
            format!("{scheme}://{host}{path}")
        }
        None => v.to_string(),
    }
}

fn clean_url(v: &str) -> Option<String> {
    let t: String = v.trim().chars().filter(|c| !crate::minisign::invisible(*c)).collect();
    let t = without_secrets(&t);
    if t.is_empty() {
        return None;
    }
    Some(if t.chars().count() > MAX_URL { t.chars().take(MAX_URL - 1).chain(std::iter::once('…')).collect() } else { t })
}

/// The stream's text, UTF-8 / ANSI or UTF-16 with a BOM. Only the [ZoneTransfer] section counts;
/// keys are case-blind, the first of each wins. None when it holds nothing VibeVerify shows.
pub fn parse(bytes: &[u8]) -> Option<Mark> {
    let text = crate::expected::decode(bytes);
    let mut m = Mark::default();
    let mut in_section = false;
    let mut seen_section = false;
    for raw in text.lines() {
        let line = raw.trim().trim_start_matches('\u{feff}');
        if line.starts_with('[') {
            in_section = line.eq_ignore_ascii_case("[ZoneTransfer]");
            seen_section |= in_section;
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim();
        if k.eq_ignore_ascii_case("ZoneId") {
            if m.zone.is_none() {
                m.zone = v.trim().parse().ok();
            }
        } else if k.eq_ignore_ascii_case("HostUrl") {
            if m.host_url.is_none() {
                m.host_url = clean_url(v);
            }
        } else if k.eq_ignore_ascii_case("ReferrerUrl") && m.referrer_url.is_none() {
            m.referrer_url = clean_url(v);
        }
    }
    (seen_section && m != Mark::default()).then_some(m)
}
