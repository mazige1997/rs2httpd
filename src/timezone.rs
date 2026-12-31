//! Timezone handling (port of src/timezone.c / timezone.h).

use crate::utils::logger;
use crate::utils::LogLevel;

pub const TIMEZONE_MAX_OFFSET_HOURS: i64 = 14;
pub const TIMEZONE_MIN_OFFSET_HOURS: i64 = -12;
const MAX_TIMEZONE_OFFSET_SECONDS: i64 = TIMEZONE_MAX_OFFSET_HOURS * 3600;
const MIN_TIMEZONE_OFFSET_SECONDS: i64 = TIMEZONE_MIN_OFFSET_HOURS * 3600;

/// Parse a UTC offset string like "UTC", "UTC+8", "UTC-5".
/// Returns (offset_seconds, bytes_consumed).
pub fn parse_utc_offset(s: &str) -> Result<(i32, usize), ()> {
    let bytes = s.as_bytes();
    if bytes.len() < 3 || &bytes[..3] != b"UTC" {
        return Err(());
    }
    let mut pos = 3;
    if pos == bytes.len() {
        return Ok((0, pos));
    }
    // Bare "UTC" followed by anything other than +/- ends the spec
    if bytes[pos] != b'+' && bytes[pos] != b'-' {
        return Ok((0, pos));
    }
    let sign: i64 = if bytes[pos] == b'+' { 1 } else { -1 };
    pos += 1;
    let digits_start = pos;
    let mut value: i64 = 0;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        value = value * 10 + (bytes[pos] - b'0') as i64;
        pos += 1;
        if value > 1_000_000 {
            value = 1_000_000; // saturate; range check below fails
        }
    }
    if pos == digits_start {
        return Err(());
    }
    if value < 0 || value > TIMEZONE_MAX_OFFSET_HOURS {
        return Err(());
    }
    let seconds = sign * value * 3600;
    if seconds < MIN_TIMEZONE_OFFSET_SECONDS || seconds > MAX_TIMEZONE_OFFSET_SECONDS {
        return Err(());
    }
    Ok((seconds as i32, pos))
}

/// Strict variant used by callers that need full-token validation.
pub fn parse_exact_utc_offset(value: &str) -> Result<i32, ()> {
    let (offset, consumed) = parse_utc_offset(value)?;
    if consumed != value.len() {
        return Err(());
    }
    Ok(offset)
}

/// Parse timezone from User-Agent "TZ/UTC+8" style markers.
pub fn parse_from_user_agent(user_agent: &str) -> Result<i32, ()> {
    let marker = match user_agent.find("TZ/") {
        Some(i) => i,
        None => {
            logger(LogLevel::Debug, "Timezone: No TZ marker in User-Agent");
            return Err(());
        }
    };
    match parse_utc_offset(&user_agent[marker + 3..]) {
        Ok((offset, _)) => {
            logger(
                LogLevel::Debug,
                &format!(
                    "Timezone: Parsed timezone offset: UTC{:+} ({} seconds)",
                    offset / 3600,
                    offset
                ),
            );
            Ok(offset)
        }
        Err(_) => {
            logger(LogLevel::Info, "Timezone: Failed to parse timezone from User-Agent");
            Err(())
        }
    }
}

/// ISO8601 formatting of a UTC calendar (port of timezone_format_time_iso8601).
pub fn format_time_iso8601(
    tm: &crate::timeutil::TmUtc,
    milliseconds: i32,
    timezone_suffix: &str,
) -> Result<String, ()> {
    if milliseconds < -1 || milliseconds > 999 {
        return Err(());
    }
    if milliseconds >= 0 {
        Ok(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}{}",
            tm.year,
            tm.month,
            tm.day,
            tm.hour,
            tm.minute,
            tm.second,
            milliseconds,
            timezone_suffix
        ))
    } else {
        Ok(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}",
            tm.year, tm.month, tm.day, tm.hour, tm.minute, tm.second, timezone_suffix
        ))
    }
}

/// Convert a Unix timestamp to UTC calendar fields (gmtime equivalent).
pub fn gmtime(ts: i64) -> Option<crate::timeutil::TmUtc> {
    crate::timeutil::gmtime(ts)
}

/// Parse a numeric timezone suffix (±HH:MM or ±HHMM).
/// Returns (offset_seconds, normalized_suffix, consumed_len).
fn parse_numeric_tz_suffix(s: &str) -> Result<(i32, String, usize), ()> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || (bytes[0] != b'+' && bytes[0] != b'-') {
        return Err(());
    }
    let sign = if bytes[0] == b'-' { -1i64 } else { 1i64 };
    let is_compact = s.len() == 5 && s[1..].bytes().all(|b| b.is_ascii_digit());
    let (hours, minutes, consumed) = if is_compact {
        let h: i64 = s[1..3].parse().map_err(|_| ())?;
        let m: i64 = s[3..5].parse().map_err(|_| ())?;
        (h, m, 5usize)
    } else {
        if bytes.len() < 6 || bytes[3] != b':' {
            return Err(());
        }
        let h: i64 = s[1..3].parse().map_err(|_| ())?;
        let m: i64 = s[4..6].parse().map_err(|_| ())?;
        (h, m, 6usize)
    };
    if hours < 0 || hours > TIMEZONE_MAX_OFFSET_HOURS || minutes < 0 || minutes > 59 {
        return Err(());
    }
    let offset = (sign * (hours * 3600 + minutes * 60)) as i32;
    let suffix = if is_compact {
        format!("{}{:02}{:02}", bytes[0] as char, hours, minutes)
    } else {
        format!("{}{:02}:{:02}", bytes[0] as char, hours, minutes)
    };
    Ok((offset, suffix, consumed))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeFormat {
    Epoch,
    Compact,
    BasicIso,
    Iso,
    Unknown,
}

#[derive(Debug, Clone)]
struct ParsedTime {
    format: TimeFormat,
    /// The date/time fields read as if they were UTC
    wall_clock: i64,
    /// -1 if not present
    milliseconds: i32,
    has_timezone: bool,
    timezone_offset: i32,
    /// Zone notation to reproduce when formatting
    suffix: String,
}

fn parse_iso_suffix(s: &str, out: &mut ParsedTime) -> Result<(), ()> {
    if s.is_empty() {
        return Ok(());
    }
    if s.starts_with('Z') && s.len() == 1 {
        out.suffix = "Z".to_string();
    } else {
        let (offset, suffix, consumed) = parse_numeric_tz_suffix(s)?;
        if consumed != s.len() {
            return Err(());
        }
        out.timezone_offset = offset;
        out.suffix = suffix;
    }
    out.has_timezone = true;
    Ok(())
}

fn parse_compact_suffix(s: &str, out: &mut ParsedTime) -> Result<(), ()> {
    if s.is_empty() {
        return Ok(());
    }
    let number = s.strip_prefix(' ').unwrap_or(s);
    if s != "GMT" {
        if number.len() != 5
            || !number[1..].bytes().all(|b| b.is_ascii_digit())
            || number.starts_with('+')
            || number.starts_with('-')
        {
            return Err(());
        }
        let (offset, _normalized, _consumed) = parse_numeric_tz_suffix(number)?;
        out.timezone_offset = offset;
    }
    out.suffix = s.to_string();
    out.has_timezone = true;
    Ok(())
}

/// Detect the format of a time string and parse it. Ok for Unknown too.
fn parse_time(input: &str) -> Result<ParsedTime, ()> {
    let digit_count = input.bytes().take_while(|b| b.is_ascii_digit()).count();
    let input_len = input.len();
    let mut out = ParsedTime {
        format: TimeFormat::Unknown,
        wall_clock: 0,
        milliseconds: -1,
        has_timezone: false,
        timezone_offset: 0,
        suffix: String::new(),
    };

    if input_len <= 10 && digit_count == input_len && input_len > 0 {
        out.format = TimeFormat::Epoch;
        out.wall_clock = input.parse::<i64>().map_err(|_| ())?;
        out.has_timezone = true;
        return Ok(out);
    }

    let (y, mo, d, h, mi, sec): (i32, i32, i32, i32, i32, i32);
    if digit_count == 14 {
        parse_compact_suffix(&input[14..], &mut out)?;
        out.format = TimeFormat::Compact;
        y = input[0..4].parse().map_err(|_| ())?;
        mo = input[4..6].parse().map_err(|_| ())?;
        d = input[6..8].parse().map_err(|_| ())?;
        h = input[8..10].parse().map_err(|_| ())?;
        mi = input[10..12].parse().map_err(|_| ())?;
        sec = input[12..14].parse().map_err(|_| ())?;
    } else if digit_count == 8 && input.as_bytes().get(8) == Some(&b'T') && input[9..].bytes().filter(|b| b.is_ascii_digit()).count() >= 6 {
        out.format = TimeFormat::BasicIso;
        y = input[0..4].parse().map_err(|_| ())?;
        mo = input[4..6].parse().map_err(|_| ())?;
        d = input[6..8].parse().map_err(|_| ())?;
        h = input[9..11].parse().map_err(|_| ())?;
        mi = input[11..13].parse().map_err(|_| ())?;
        sec = input[13..15].parse().map_err(|_| ())?;
        parse_iso_suffix(&input[15..], &mut out).map_err(|_| {
            logger(LogLevel::Error, &format!("Timezone: Invalid suffix in basic ISO 8601 time: {input}"));
        })?;
    } else if input.contains('T') {
        out.format = TimeFormat::Iso;
        // %4d-%2d-%2dT%2d:%2d:%2d
        if input.len() < 19 {
            return Err(());
        }
        let b = input.as_bytes();
        if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
            logger(LogLevel::Error, &format!("Timezone: Failed to parse ISO 8601 time: {input}"));
            return Err(());
        }
        y = input[0..4].parse().map_err(|_| ())?;
        mo = input[5..7].parse().map_err(|_| ())?;
        d = input[8..10].parse().map_err(|_| ())?;
        h = input[11..13].parse().map_err(|_| ())?;
        mi = input[14..16].parse().map_err(|_| ())?;
        sec = input[17..19].parse().map_err(|_| ())?;
        let mut suffix = &input[19..];
        if suffix.starts_with('.') {
            let rest = &suffix[1..];
            let digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
            if digits > 0 {
                let value: i32 = rest[..digits].parse().map_err(|_| ())?;
                out.milliseconds = match digits {
                    1 => value * 100,
                    2 => value * 10,
                    _ => value,
                };
                suffix = &rest[digits..];
            }
        }
        parse_iso_suffix(suffix, &mut out).map_err(|_| {
            logger(LogLevel::Error, &format!("Timezone: Invalid suffix in ISO 8601 time: {input}"));
        })?;
    } else {
        out.format = TimeFormat::Unknown;
        return Ok(out);
    }

    // 60 allows for leap seconds
    if y < 1900
        || mo < 1
        || mo > 12
        || d < 1
        || d > 31
        || !(0..=23).contains(&h)
        || !(0..=59).contains(&mi)
        || !(0..=60).contains(&sec)
    {
        logger(LogLevel::Error, &format!("Timezone: Date or time out of range: {input}"));
        return Err(());
    }

    out.wall_clock = crate::timeutil::timegm(y, mo, d, h, mi, sec);
    if out.wall_clock == -1 && !(y == 1900 && mo == 1 && d == 1) {
        logger(LogLevel::Error, &format!("Timezone: Failed to convert time to timestamp: {input}"));
        return Err(());
    }
    Ok(out)
}

/// Convert a time string to UTC, preserving its format
/// (port of timezone_convert_time_with_offset).
pub fn convert_time_with_offset(
    input_time: &str,
    tz_offset_seconds: i32,
    additional_offset_seconds: i32,
) -> Result<String, ()> {
    let parsed = parse_time(input_time)?;
    let mut timestamp = parsed.wall_clock + additional_offset_seconds as i64;
    if !parsed.has_timezone {
        timestamp -= tz_offset_seconds as i64;
    }

    let tm = gmtime(timestamp).ok_or(())?;

    match parsed.format {
        TimeFormat::Epoch => Ok(format!("{timestamp}")),
        TimeFormat::Compact | TimeFormat::BasicIso => {
            let compact = if parsed.format == TimeFormat::Compact {
                format!(
                    "{:04}{:02}{:02}{:02}{:02}{:02}",
                    tm.year, tm.month, tm.day, tm.hour, tm.minute, tm.second
                )
            } else {
                format!(
                    "{:04}{:02}{:02}T{:02}{:02}{:02}",
                    tm.year, tm.month, tm.day, tm.hour, tm.minute, tm.second
                )
            };
            Ok(format!("{compact}{}", parsed.suffix))
        }
        TimeFormat::Iso => format_time_iso8601(&tm, parsed.milliseconds, &parsed.suffix),
        TimeFormat::Unknown => Ok(input_time.to_string()),
    }
}

/// Parse a time string to a UTC epoch value.
pub fn parse_to_utc(input_time: &str, tz_offset_seconds: i32, additional_offset_seconds: i32) -> Result<i64, ()> {
    let parsed = parse_time(input_time)?;
    if parsed.format == TimeFormat::Unknown {
        return Err(());
    }
    Ok(parsed.wall_clock
        - if parsed.has_timezone {
            parsed.timezone_offset as i64
        } else {
            tz_offset_seconds as i64
        }
        + additional_offset_seconds as i64)
}

/// Current wall clock as seconds since the epoch.
pub fn now_utc() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_offset_parse() {
        assert_eq!(parse_utc_offset("UTC").unwrap(), (0, 3));
        assert_eq!(parse_utc_offset("UTC+8").unwrap(), (8 * 3600, 5));
        assert_eq!(parse_utc_offset("UTC-5").unwrap(), (-5 * 3600, 5));
        assert_eq!(parse_utc_offset("UTC+8 rest").unwrap(), (8 * 3600, 5));
        assert!(parse_exact_utc_offset("UTC+8 rest").is_err());
        assert!(parse_exact_utc_offset("UTC+15").is_err());
        assert!(parse_exact_utc_offset("CST").is_err());
    }

    #[test]
    fn compact_convert() {
        // "20250930150000" with tz=+8h, +1h additional
        let out = convert_time_with_offset("20250930150000", 8 * 3600, 3600).unwrap();
        assert_eq!(out, "20250930080000");
        // With own GMT suffix, tz ignored
        let out = convert_time_with_offset("20250930150000GMT", 8 * 3600, 3600).unwrap();
        assert_eq!(out, "20250930160000GMT");
    }

    #[test]
    fn iso_convert() {
        let out = convert_time_with_offset("2025-09-30T15:00:00", 8 * 3600, 3600).unwrap();
        assert_eq!(out, "2025-09-30T08:00:00");
        let out = convert_time_with_offset("2025-09-30T15:00:00+08:00", 0, 3600).unwrap();
        assert_eq!(out, "2025-09-30T16:00:00+08:00");
    }

    #[test]
    fn epoch_convert() {
        let out = convert_time_with_offset("1696089600", 0, 3600).unwrap();
        assert_eq!(out, "1696093200");
    }

    #[test]
    fn parse_to_utc_works() {
        let t = parse_to_utc("20250930150000", 8 * 3600, 0).unwrap();
        assert_eq!(t, parse_to_utc("20250930070000", 0, 0).unwrap());
        // ±HHMM suffix ambiguity handled by caller
        assert!(parse_to_utc("bogus", 0, 0).is_err());
    }
}
