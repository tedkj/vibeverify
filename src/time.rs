//! Times as the window shows them: the local wall clock, "2026-10-18 14:02".

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Seconds since 1970 as local "YYYY-MM-DD hh:mm". Empty when Windows cannot convert it.
pub fn local(unix: u64) -> String {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    let Some(ft) = unix.checked_mul(10_000_000).and_then(|t| t.checked_add(116_444_736_000_000_000)) else { return String::new() };
    let ft = FILETIME { dwLowDateTime: ft as u32, dwHighDateTime: (ft >> 32) as u32 };
    let mut utc: SYSTEMTIME = unsafe { std::mem::zeroed() };
    let mut loc: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe {
        if FileTimeToSystemTime(&ft, &mut utc) == 0 || SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut loc) == 0 {
            return String::new();
        }
    }
    format!("{:04}-{:02}-{:02} {:02}:{:02}", loc.wYear, loc.wMonth, loc.wDay, loc.wHour, loc.wMinute)
}

pub fn unix(t: SystemTime) -> Option<u64> {
    t.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// A file time as local text.
pub fn local_of(t: SystemTime) -> String {
    unix(t).map(local).unwrap_or_default()
}

/// "1.4 GB/s", from bytes over a duration.
pub fn speed(bytes: u64, took: Duration) -> String {
    let s = took.as_secs_f64();
    if s <= 0.0 {
        return String::new();
    }
    format!("{}/s", size(((bytes as f64) / s) as u64))
}

/// A duration as people read it: "4 ms", "0.42 s", "12.3 s", "4 min 05 s".
pub fn took(d: Duration) -> String {
    let ms = d.as_millis();
    if ms < 1000 {
        format!("{ms} ms")
    } else if ms < 10_000 {
        format!("{:.2} s", d.as_secs_f64())
    } else if ms < 60_000 {
        format!("{:.1} s", d.as_secs_f64())
    } else {
        format!("{} min {:02} s", ms / 60_000, (ms / 1000) % 60)
    }
}

/// Bytes in the window's units (1024-based, as Explorer): "812 B", "4.0 KB", "1.4 GB".
pub fn size(n: u64) -> String {
    const U: [&str; 5] = ["KB", "MB", "GB", "TB", "PB"];
    if n < 1024 {
        return format!("{n} B");
    }
    let mut v = n as f64 / 1024.0;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if v >= 100.0 { format!("{v:.0} {}", U[i]) } else { format!("{v:.1} {}", U[i]) }
}

/// 4211840 -> "4 211 840" (thin groups, as VibeWare writes counts).
pub fn group(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}
