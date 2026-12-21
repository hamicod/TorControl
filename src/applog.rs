//! Append-only application log at `%APPDATA%\TorControl\app.log`.
//!
//! The Logs tab in settings shows the tail of this file, so app-level events (startup,
//! commands, Tor phase changes, notices, shutdown) stay visible even after a crash or a
//! restart. One process owns the file (the instance lock guarantees a single instance);
//! the handle is opened once at startup and every line is flushed immediately.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
#[cfg(not(windows))]
use std::time::{SystemTime, UNIX_EPOCH};

static FILE: OnceLock<Mutex<Option<File>>> = OnceLock::new();

/// Rotate the log once it grows past this size so it never fills the disk.
const MAX_BYTES: u64 = 1_048_576;

/// Opens (and if needed rotates) the application log. A failure is silently ignored:
/// logging must never stop the app from running.
pub fn init(path: PathBuf) {
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() > MAX_BYTES {
            let _ = fs::rename(&path, path.with_extension("log.1"));
        }
    }
    let file = OpenOptions::new().create(true).append(true).open(&path).ok();
    *FILE.get_or_init(|| Mutex::new(None)).lock().unwrap() = file;
}

/// Writes one timestamped line. No-op when the log was never initialised (tests).
pub fn line(args: std::fmt::Arguments) {
    let Some(cell) = FILE.get() else { return };
    let Ok(mut guard) = cell.lock() else { return };
    let Some(file) = guard.as_mut() else { return };
    let _ = writeln!(file, "[{}] {}", timestamp(), args);
    let _ = file.flush();
}

macro_rules! alog {
    ($($arg:tt)*) => { $crate::applog::line(format_args!($($arg)*)) };
}
pub(crate) use alog;

/// `YYYY-MM-DD HH:MM:SS` in local time (matching the Tor/Psiphon logs), without a date crate.
#[cfg(windows)]
fn timestamp() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut st = SYSTEMTIME::default();
    unsafe { GetLocalTime(&mut st) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

/// `YYYY-MM-DD HH:MM:SS` in UTC (non-Windows builds only), without a date crate.
#[cfg(not(windows))]
fn timestamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant's `civil_from_days`: days since 1970-01-01 → (year, month, day).
#[cfg(any(not(windows), test))]
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::civil_from_days;

    #[test]
    fn civil_from_days_matches_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(20_686), (2026, 8, 21)); // 2026-08-21
        assert_eq!(civil_from_days(11_016), (2000, 2, 29)); // leap day
    }
}
