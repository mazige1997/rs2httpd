//! Minimal UTC calendar/timegm helpers shared by the timezone and RTSP code.
//! Replaces libc gmtime()/timegm() usage with a self-contained implementation.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TmUtc {
    pub year: i32,   // full year (e.g. 2025)
    pub month: i32,  // 1-12
    pub day: i32,    // 1-31
    pub hour: i32,   // 0-23
    pub minute: i32, // 0-59
    pub second: i32, // 0-60
    pub weekday: i32, // 0=Sunday .. 6=Saturday
    pub yday: i32,   // 0-365
}

impl Default for TmUtc {
    fn default() -> Self {
        Self {
            year: 1970,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            weekday: 4,
            yday: 0,
        }
    }
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// days since 1970-01-01 for a civil date (Howard Hinnant's algorithm)
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146097 + doe - 719468
}

/// inverse of days_from_civil
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = mp + if mp < 10 { 3 } else { -9 }; // [1, 12]
    (y + if m <= 2 { 1 } else { 0 }, m, d)
}

/// timegm: UTC seconds since epoch for the given civil fields.
/// Returns -1 when out of range (mirrors timegm failure).
pub fn timegm(year: i32, month: i32, day: i32, hour: i32, minute: i32, second: i32) -> i64 {
    let y = year as i64;
    let m = month as i64;
    let d = day as i64;
    if m < 1 || m > 12 {
        return -1;
    }
    if d < 1 || d > days_in_month(y, m) {
        return -1;
    }
    let days = days_from_civil(y, m, d);
    days * 86400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64
}

/// gmtime: UTC calendar fields for seconds since epoch.
pub fn gmtime(ts: i64) -> Option<TmUtc> {
    if ts < -62_167_219_200 {
        // Before year 0 is out of range
        return None;
    }
    let days = ts.div_euclid(86400);
    let secs = ts.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    let hour = (secs / 3600) as i32;
    let minute = ((secs % 3600) / 60) as i32;
    let second = (secs % 60) as i32;
    // weekday: 1970-01-01 was a Thursday (4)
    let weekday = ((days + 4).rem_euclid(7)) as i32;
    // yday: days since Jan 1
    let jan1 = days_from_civil(y, 1, 1);
    let yday = (days - jan1) as i32;
    Some(TmUtc {
        year: y as i32,
        month: m as i32,
        day: d as i32,
        hour,
        minute,
        second,
        weekday,
        yday,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timegm_gmtime_roundtrip() {
        let ts = 1696089600i64; // 2023-09-30T15:46:40Z? verify via roundtrip
        let tm = gmtime(ts).unwrap();
        assert_eq!(timegm(tm.year, tm.month, tm.day, tm.hour, tm.minute, tm.second), ts);
        // Known value: 2025-09-30T15:00:00Z
        let ts2 = timegm(2025, 9, 30, 15, 0, 0);
        let tm2 = gmtime(ts2).unwrap();
        assert_eq!((tm2.year, tm2.month, tm2.day, tm2.hour, tm2.minute, tm2.second), (2025, 9, 30, 15, 0, 0));
        // Epoch
        let t0 = gmtime(0).unwrap();
        assert_eq!((t0.year, t0.month, t0.day, t0.hour, t0.minute, t0.second), (1970, 1, 1, 0, 0, 0));
        assert_eq!(t0.weekday, 4); // Thursday
        // Leap day
        let leap = timegm(2024, 2, 29, 12, 0, 0);
        let ltm = gmtime(leap).unwrap();
        assert_eq!((ltm.month, ltm.day), (2, 29));
    }
}
