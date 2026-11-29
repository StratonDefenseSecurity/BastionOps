//! .NET-compatible timestamps (100 ns ticks since 0001-01-01) and formatting.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const TICKS_PER_SECOND: i64 = 10_000_000;
pub const UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;
const TICKS_PER_DAY: i64 = 86_400 * TICKS_PER_SECOND;

/// A .NET `DateTime`: ticks plus whether it is UTC (`Kind.Utc`) or
/// unspecified (`default(DateTime)` and values parsed without an offset).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Timestamp {
    pub ticks: i64,
    pub utc: bool,
}

impl Default for Timestamp {
    /// `default(DateTime)`: 0001-01-01T00:00:00, unspecified kind.
    fn default() -> Self {
        Self { ticks: 0, utc: false }
    }
}

impl PartialOrd for Timestamp {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Timestamp {
    /// Like .NET, comparison uses ticks only.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.ticks.cmp(&other.ticks)
    }
}

impl Timestamp {
    pub fn now() -> Self {
        Self::from_system_time(SystemTime::now())
    }

    pub fn from_ticks_utc(ticks: i64) -> Self {
        Self { ticks, utc: true }
    }

    pub fn from_system_time(time: SystemTime) -> Self {
        let ticks = match time.duration_since(UNIX_EPOCH) {
            Ok(d) => UNIX_EPOCH_TICKS + d.as_secs() as i64 * TICKS_PER_SECOND + (d.subsec_nanos() / 100) as i64,
            Err(e) => {
                let d = e.duration();
                UNIX_EPOCH_TICKS - d.as_secs() as i64 * TICKS_PER_SECOND - (d.subsec_nanos() / 100) as i64
            }
        };
        Self { ticks, utc: true }
    }

    pub fn is_default(&self) -> bool {
        self.ticks == 0
    }

    pub fn add_seconds(self, seconds: f64) -> Self {
        Self { ticks: self.ticks + (seconds * TICKS_PER_SECOND as f64) as i64, utc: self.utc }
    }

    pub fn add_duration(self, duration: Duration) -> Self {
        Self { ticks: self.ticks + (duration.as_nanos() / 100) as i64, utc: self.utc }
    }

    pub fn sub_duration(self, duration: Duration) -> Self {
        Self { ticks: self.ticks - (duration.as_nanos() / 100) as i64, utc: self.utc }
    }

    /// `(this - earlier).TotalSeconds`.
    pub fn seconds_since(&self, earlier: Timestamp) -> f64 {
        (self.ticks - earlier.ticks) as f64 / TICKS_PER_SECOND as f64
    }

    pub fn unix_seconds(&self) -> i64 {
        (self.ticks - UNIX_EPOCH_TICKS).div_euclid(TICKS_PER_SECOND)
    }

    fn parts(&self) -> (i64, u32, u32, u32, u32, u32, i64) {
        let days = self.ticks.div_euclid(TICKS_PER_DAY);
        let rem = self.ticks.rem_euclid(TICKS_PER_DAY);
        // days since 0001-01-01 -> days since 1970-01-01
        let (y, m, d) = civil_from_days(days - 719_162);
        let seconds = rem / TICKS_PER_SECOND;
        let fraction = rem % TICKS_PER_SECOND;
        (y, m, d, (seconds / 3600) as u32, ((seconds / 60) % 60) as u32, (seconds % 60) as u32, fraction)
    }

    /// System.Text.Json format: fraction trimmed of trailing zeros (omitted
    /// when zero), `Z` only for UTC values.
    pub fn to_stj(&self) -> String {
        let (y, mo, d, h, mi, s, fraction) = self.parts();
        let mut out = format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}");
        if fraction != 0 {
            let digits = format!("{fraction:07}");
            out.push('.');
            out.push_str(digits.trim_end_matches('0'));
        }
        if self.utc {
            out.push('Z');
        }
        out
    }

    /// `ToString("O")`: always seven fraction digits.
    pub fn to_o(&self) -> String {
        let (y, mo, d, h, mi, s, fraction) = self.parts();
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{fraction:07}{}", if self.utc { "Z" } else { "" })
    }

    pub fn yyyymmdd(&self) -> String {
        let (y, mo, d, ..) = self.parts();
        format!("{y:04}{mo:02}{d:02}")
    }

    pub fn hhmmssfff(&self) -> String {
        let (_, _, _, h, mi, s, fraction) = self.parts();
        format!("{h:02}{mi:02}{s:02}{:03}", fraction / 10_000)
    }

    /// `yyyy-MM-dd HH:mm:ss.fff` in local time (audit log line prefix).
    pub fn local_log_stamp(&self) -> String {
        let local = Self { ticks: self.ticks + local_offset_seconds(self.unix_seconds()) * TICKS_PER_SECOND, utc: false };
        let (y, mo, d, h, mi, s, fraction) = local.parts();
        format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}.{:03}", fraction / 10_000)
    }

    /// Parses ISO 8601 `yyyy-MM-ddTHH:mm:ss[.f{1,7}][Z|±HH:mm]`.
    pub fn parse(value: &str) -> Option<Self> {
        let b = value.as_bytes();
        if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't' && b[10] != b' ') || b[13] != b':' || b[16] != b':' {
            return None;
        }
        let num = |range: std::ops::Range<usize>| -> Option<i64> {
            let s = value.get(range)?;
            if !s.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            s.parse().ok()
        };
        let (y, mo, d, h, mi, s) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
        if !(1..=9999).contains(&y) || !(1..=12).contains(&mo) || d < 1 || d > days_in_month(y, mo) || h > 23 || mi > 59 || s > 59 {
            return None;
        }
        let mut index = 19;
        let mut fraction: i64 = 0;
        if index < b.len() && b[index] == b'.' {
            index += 1;
            let start = index;
            while index < b.len() && b[index].is_ascii_digit() {
                index += 1;
            }
            let digits = &value[start..index];
            if digits.is_empty() {
                return None;
            }
            let mut seven: String = digits.chars().take(7).collect();
            while seven.len() < 7 {
                seven.push('0');
            }
            fraction = seven.parse().ok()?;
        }
        let days = days_from_civil(y, mo as u32, d as u32) + 719_162;
        let mut ticks = days * TICKS_PER_DAY + (h * 3600 + mi * 60 + s) * TICKS_PER_SECOND + fraction;
        let rest = &value[index..];
        let utc = match rest {
            "" => false,
            "Z" | "z" => true,
            _ => {
                let rb = rest.as_bytes();
                if rb.len() != 6 || (rb[0] != b'+' && rb[0] != b'-') || rb[3] != b':' {
                    return None;
                }
                let oh: i64 = rest[1..3].parse().ok()?;
                let om: i64 = rest[4..6].parse().ok()?;
                let offset = (oh * 3600 + om * 60) * TICKS_PER_SECOND;
                ticks += if rb[0] == b'+' { -offset } else { offset };
                true
            }
        };
        Some(Self { ticks, utc })
    }
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                29
            } else {
                28
            }
        }
    }
}

/// Days since 1970-01-01 (H. Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Local UTC offset in seconds at the given instant.
#[cfg(unix)]
#[allow(deprecated)] // libc::time_t is already 64-bit on x86-64 musl and glibc
pub fn local_offset_seconds(unix_seconds: i64) -> i64 {
    // SAFETY: localtime_r only writes into the provided struct.
    unsafe {
        let t: libc::time_t = unix_seconds as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            0
        } else {
            tm.tm_gmtoff as i64
        }
    }
}

#[cfg(not(unix))]
pub fn local_offset_seconds(_unix_seconds: i64) -> i64 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_parse_format() {
        let t = Timestamp::parse("2026-11-13T12:00:00.1234567Z").unwrap();
        assert_eq!(t.to_stj(), "2026-11-13T12:00:00.1234567Z");
        assert_eq!(Timestamp::parse("2026-11-13T12:00:00Z").unwrap().to_o(), "2026-11-13T12:00:00.0000000Z");
        assert_eq!(Timestamp::default().to_stj(), "0001-01-01T00:00:00");
        let offset = Timestamp::parse("2026-11-13T07:00:00-05:00").unwrap();
        assert_eq!(offset.to_stj(), "2026-11-13T12:00:00Z");
    }

    #[test]
    fn epoch_matches_dotnet() {
        let t = Timestamp::from_system_time(UNIX_EPOCH);
        assert_eq!(t.ticks, UNIX_EPOCH_TICKS);
        assert_eq!(t.to_stj(), "1970-01-01T00:00:00Z");
    }
}
