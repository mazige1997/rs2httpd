//! Catchup URL templates (port of src/url_template.c / url_template.h).

use crate::timezone;
use crate::timeutil::TmUtc;
use crate::utils::logger;

use crate::utils::LogLevel;

pub const URL_TEMPLATE_FRAGMENT_SIZE: usize = 2048;

/// Result of parsing a seek value (seek_parse_result_t).
#[derive(Debug, Clone, Default)]
pub struct SeekParseResult {
    pub has_seek: bool,
    pub has_range_separator: bool,
    pub has_begin: bool,
    pub has_end: bool,
    pub begin_parsed: bool,
    pub end_parsed: bool,
    pub tz_offset_seconds: i32,
    pub tz_applied: bool,
    pub seek_begin_offset_seconds: i32,
    pub seek_end_offset_seconds: i32,
    pub is_recent: bool,
    pub now_utc: i64,
    pub begin_utc: i64,
    pub end_utc: i64,
    pub begin_tm_utc: TmUtc,
    pub end_tm_utc: TmUtc,
    pub begin_tm_local: TmUtc,
    pub end_tm_local: TmUtc,
    pub recent_clock_tm_utc: TmUtc,
    pub begin_str: String,
    pub end_str: String,
}



/// Analysis of a template URL (url_template_analysis_t).
#[derive(Debug, Clone, Default)]
pub struct UrlTemplateAnalysis {
    pub needs_begin: bool,
    pub needs_end: bool,
    pub begin_template: String,
    pub end_template: String,
    pub seek_param_name: String,
}

const TIME_COMPONENTS: [(&str, &str); 6] = [
    ("yyyy", "Y"),
    ("MM", "m"),
    ("dd", "d"),
    ("HH", "H"),
    ("mm", "M"),
    ("ss", "S"),
];

const KEYWORD_NAMES: [(&str, Keyword); 9] = [
    ("utc", Keyword::Begin),
    ("start", Keyword::Begin),
    ("utcend", Keyword::End),
    ("end", Keyword::End),
    ("lutc", Keyword::Now),
    ("now", Keyword::Now),
    ("timestamp", Keyword::NowEpoch),
    ("duration", Keyword::Duration),
    ("offset", Keyword::Offset),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Keyword {
    None,
    Begin,
    End,
    Now,
    NowEpoch,
    Duration,
    Offset,
    Component,
}

fn find_time_component(name: &str, use_short: bool) -> Option<usize> {
    TIME_COMPONENTS
        .iter()
        .enumerate()
        .find(|(_, (long, short))| (if use_short { *short } else { *long }) == name)
        .map(|(i, _)| i)
}

fn find_keyword(name: &str, use_short: bool) -> Keyword {
    if let Some((_, k)) = KEYWORD_NAMES.iter().find(|(n, _)| *n == name) {
        return *k;
    }
    if find_time_component(name, use_short).is_some() {
        Keyword::Component
    } else {
        Keyword::None
    }
}

fn keyword_takes_pattern(k: Keyword) -> bool {
    matches!(
        k,
        Keyword::Begin | Keyword::End | Keyword::Now | Keyword::NowEpoch
    )
}

fn is_be_placeholder(inner: &str) -> bool {
    let b = inner.as_bytes();
    b.len() >= 3 && b[0] == b'(' && (b[1] == b'b' || b[1] == b'e') && b[2] == b')'
}

/// Which seek times a piece of a URL refers to.
#[derive(Debug, Clone, Copy, Default)]
struct TemplateUsage {
    has_begin: bool,
    has_end: bool,
    needs_begin: bool,
    needs_end: bool,
}

fn classify_placeholder(inner: &str, use_short: bool) -> TemplateUsage {
    let keyword = if inner.len() >= 3 && is_be_placeholder(inner) {
        if inner.as_bytes()[1] == b'b' {
            Keyword::Begin
        } else {
            Keyword::End
        }
    } else {
        let name = inner.split(':').next().unwrap_or("");
        let mut keyword = find_keyword(name, use_short);
        if keyword == Keyword::None && use_short {
            keyword = find_keyword(name, false);
        }
        keyword
    };

    let mut usage = TemplateUsage::default();
    usage.has_begin = keyword == Keyword::Begin || keyword == Keyword::Component;
    usage.has_end = keyword == Keyword::End;
    usage.needs_begin = usage.has_begin || keyword == Keyword::Duration || keyword == Keyword::Offset;
    usage.needs_end = usage.has_end || keyword == Keyword::Duration;
    usage
}

/// Find the next ${...} or {...} placeholder; returns (placeholder_range, usage).
fn next_placeholder(text: &str, cursor: &mut usize) -> Option<(std::ops::Range<usize>, TemplateUsage)> {
    let bytes = text.as_bytes();
    let start_all = 0;
    let mut p = *cursor;
    while p < bytes.len() {
        let dollar = bytes[p] == b'$' && p + 1 < bytes.len() && bytes[p + 1] == b'{';
        let plain_open = bytes[p] == b'{' && (p == start_all || bytes[p - 1] != b'$');
        if dollar || plain_open {
            let inner_start = p + if dollar { 2 } else { 1 };
            let closing = text[inner_start..].find('}').map(|i| i + inner_start);
            if let Some(closing) = closing {
                let inner = &text[inner_start..closing];
                let usage = classify_placeholder(inner, !dollar);
                *cursor = closing + 1;
                return Some((p..closing + 1, usage));
            }
        }
        p += 1;
    }
    *cursor = bytes.len();
    None
}

fn add_usage(total: &mut TemplateUsage, usage: &TemplateUsage) {
    total.has_begin |= usage.has_begin;
    total.has_end |= usage.has_end;
    total.needs_begin |= usage.needs_begin;
    total.needs_end |= usage.needs_end;
}

fn scan_usage(text: &str) -> TemplateUsage {
    let mut total = TemplateUsage::default();
    let mut cursor = 0;
    while let Some((_, usage)) = next_placeholder(text, &mut cursor) {
        add_usage(&mut total, &usage);
    }
    total
}

/// Find the '-' of a "begin-end" value.
fn find_template_range_separator(value: &str) -> Option<usize> {
    let bytes = value.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'-' {
            let left = scan_usage(&value[..i]);
            if left.has_begin && !left.has_end && scan_usage(&value[i + 1..]).has_end {
                return Some(i);
            }
        }
    }
    None
}

/// Analyze a template URL (port of url_template_analyze).
pub fn url_template_analyze(url: &str) -> Result<UrlTemplateAnalysis, ()> {
    let mut analysis = UrlTemplateAnalysis {
        begin_template: String::new(),
        end_template: String::new(),
        ..Default::default()
    };
    let mut total = TemplateUsage::default();

    let path_end = url.find('?').unwrap_or(url.len());

    // Path placeholders
    {
        let path = &url[..path_end];
        let mut cursor = 0;
        while let Some((range, usage)) = next_placeholder(path, &mut cursor) {
            let piece = &path[range.clone()];
            add_usage(&mut total, &usage);
            if usage.has_begin && analysis.begin_template.len() + piece.len() >= URL_TEMPLATE_FRAGMENT_SIZE {
                logger(LogLevel::Warn, "Template fragments exceed buffer size");
                return Err(());
            }
            if usage.has_end && analysis.end_template.len() + piece.len() >= URL_TEMPLATE_FRAGMENT_SIZE {
                logger(LogLevel::Warn, "Template fragments exceed buffer size");
                return Err(());
            }
            if usage.has_begin {
                analysis.begin_template.push_str(piece);
            }
            if usage.has_end {
                analysis.end_template.push_str(piece);
            }
        }
    }

    if path_end < url.len() {
        let query = &url[path_end + 1..];
        analyze_query(query, &mut analysis, &mut total)?;
    }

    analysis.needs_begin = total.needs_begin;
    analysis.needs_end = total.needs_end;
    Ok(analysis)
}

fn analyze_query(
    query: &str,
    analysis: &mut UrlTemplateAnalysis,
    total: &mut TemplateUsage,
) -> Result<(), ()> {
    let mut range_name = String::new();
    let mut explicit_name = String::new();
    let mut found_begin = false;
    let mut found_end = false;

    let mut rest = query;
    while !rest.is_empty() {
        let end_pos = rest.find('&').unwrap_or(rest.len());
        let part = &rest[..end_pos];
        if let Some(eq) = part.find('=') {
            let name = &part[..eq];
            let value = &part[eq + 1..];
            let mut usage = scan_usage(value);

            if explicit_name.is_empty() && name.eq_ignore_ascii_case("r2h-seek-name") {
                explicit_name = value.to_string();
            }

            add_usage(total, &usage);

            let mut begin_end = value.len();
            let mut end_start = 0usize;
            if usage.has_begin && usage.has_end {
                match find_template_range_separator(value) {
                    Some(sep) => {
                        begin_end = sep;
                        end_start = sep + 1;
                        if range_name.is_empty() {
                            range_name = name.to_string();
                        }
                    }
                    None => {
                        usage.has_begin = false;
                        usage.has_end = false;
                    }
                }
            }

            if usage.has_begin && !found_begin {
                if analysis.begin_template.len() + begin_end >= URL_TEMPLATE_FRAGMENT_SIZE {
                    logger(LogLevel::Warn, "Template fragments exceed buffer size");
                    return Err(());
                }
                analysis.begin_template = value[..begin_end].to_string();
                found_begin = true;
            }
            if usage.has_end && !found_end {
                if analysis.end_template.len() + (value.len() - end_start) >= URL_TEMPLATE_FRAGMENT_SIZE {
                    logger(LogLevel::Warn, "Template fragments exceed buffer size");
                    return Err(());
                }
                analysis.end_template = value[end_start..].to_string();
                found_end = true;
            }
        }
        rest = if end_pos < rest.len() { &rest[end_pos + 1..] } else { "" };
    }

    // The parameter holding the range is the seek parameter only if it is
    // named as such, explicitly or by convention.
    let is_seek = if !explicit_name.is_empty() {
        range_name.eq_ignore_ascii_case(&explicit_name)
    } else {
        range_name.eq_ignore_ascii_case("playseek") || range_name.eq_ignore_ascii_case("tvdr")
    };
    if is_seek {
        analysis.seek_param_name = range_name;
    }
    Ok(())
}

/// Whether the URL contains any resolvable placeholder
/// (port of url_template_has_placeholders).
pub fn url_template_has_placeholders(url: &str) -> bool {
    if url.contains("${") {
        return true;
    }
    let bytes = url.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'{' {
            i += 1;
            let rest = &url[i..];
            if is_be_placeholder(rest) {
                return true;
            }
            let name_len = rest.find([':', '}']).unwrap_or(rest.len());
            let keyword = find_keyword(&rest[..name_len], true);
            if keyword != Keyword::None
                && (rest.as_bytes().get(name_len) == Some(&b'}')
                    || (rest.as_bytes().get(name_len) == Some(&b':')
                        && keyword_takes_pattern(keyword)
                        && rest.contains('}')))
            {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn get_tm_component(t: &TmUtc, index: usize) -> i32 {
    match index {
        0 => t.year,
        1 => t.month,
        2 => t.day,
        3 => t.hour,
        4 => t.minute,
        5 => t.second,
        _ => -1,
    }
}

fn format_time_by_pattern(t: &TmUtc, fmt: &str, use_short: bool) -> Result<String, ()> {
    let mut out = String::new();
    let bytes = fmt.as_bytes();
    let mut p = 0;
    while p < bytes.len() {
        let mut matched = false;
        for (i, (long, short)) in TIME_COMPONENTS.iter().enumerate() {
            let name = if use_short { *short } else { *long };
            if fmt[p..].starts_with(name) {
                let comp = get_tm_component(t, i);
                let width = if i == 0 { 4 } else { 2 };
                out.push_str(&format!("{comp:0width$}", width = width));
                p += name.len();
                matched = true;
                break;
            }
        }
        if !matched {
            // copy the raw byte (ASCII-safe)
            out.push(bytes[p] as char);
            p += 1;
        }
    }
    Ok(out)
}

/// Render "(b)pattern" or "(e)pattern".
fn render_be_format(
    inner: &str,
    use_short: bool,
    ctx: &SeekParseResult,
) -> Result<String, ()> {
    let is_begin = inner.as_bytes()[1] == b'b';
    let pattern = &inner[3..];
    let tm_utc = if is_begin { &ctx.begin_tm_utc } else { &ctx.end_tm_utc };
    let mut tm = if is_begin { &ctx.begin_tm_local } else { &ctx.end_tm_local };

    if (is_begin && !ctx.begin_parsed) || (!is_begin && !ctx.end_parsed) {
        logger(
            LogLevel::Error,
            &format!(
                "Template requires {} time but seek value does not provide it",
                if is_begin { "begin" } else { "end" }
            ),
        );
        return Err(());
    }

    if pattern.is_empty() {
        return timezone::format_time_iso8601(tm_utc, 0, "Z");
    }

    let mut pattern = pattern.to_string();
    // "|UTC" and ":utc" both force UTC output.
    if pattern.len() >= 4 {
        let tail = &pattern[pattern.len() - 4..];
        if tail.eq_ignore_ascii_case("|UTC") || tail.eq_ignore_ascii_case(":UTC") {
            pattern.truncate(pattern.len() - 4);
            tm = tm_utc;
        }
    }

    if pattern == "timestamp" {
        return Ok(format!("{}", if is_begin { ctx.begin_utc } else { ctx.end_utc }));
    }

    format_time_by_pattern(tm, &pattern, use_short)
}

/// Render "keyword" or "keyword:pattern". Ok(Some(v)) rendered,
/// Ok(None) unknown placeholder, Err error.
fn render_keyword(
    inner: &str,
    use_short: bool,
    ctx: &SeekParseResult,
    now_tm: &TmUtc,
) -> Result<Option<String>, ()> {
    let (name, pattern) = match inner.find(':') {
        Some(i) => (&inner[..i], Some(&inner[i + 1..])),
        None => (inner, None),
    };

    let keyword = find_keyword(name, use_short);
    if keyword == Keyword::None || (pattern.is_some() && !keyword_takes_pattern(keyword)) {
        return Ok(None);
    }

    if (keyword == Keyword::End || keyword == Keyword::Duration) && !ctx.end_parsed {
        return Err(());
    }
    if matches!(
        keyword,
        Keyword::Begin | Keyword::Component | Keyword::Duration | Keyword::Offset
    ) && !ctx.begin_parsed
    {
        return Err(());
    }

    if keyword == Keyword::Duration {
        return Ok(Some(format!("{}", ctx.end_utc - ctx.begin_utc)));
    }
    if keyword == Keyword::Offset {
        return Ok(Some(format!("{}", ctx.now_utc - ctx.begin_utc)));
    }
    if keyword == Keyword::NowEpoch && pattern.is_none() {
        return Ok(Some(format!("{}", ctx.now_utc)));
    }

    let tm = match keyword {
        Keyword::Begin | Keyword::Component => &ctx.begin_tm_utc,
        Keyword::End => &ctx.end_tm_utc,
        _ => now_tm,
    };

    // A lone component is a pattern of its own
    let pattern = if keyword == Keyword::Component {
        Some(name)
    } else {
        pattern
    };

    match pattern {
        Some(p) => Ok(Some(format_time_by_pattern(tm, p, use_short)?)),
        None => Ok(Some(timezone::format_time_iso8601(tm, 0, "Z")?)),
    }
}

/// Render one placeholder. Ok(Some(rendered, consumed_including_brace)),
/// Ok(None) unknown, Err error.
fn render_placeholder(
    inner_start: &str,
    use_short: bool,
    ctx: &SeekParseResult,
    now_tm: &TmUtc,
) -> Result<Option<(String, usize)>, ()> {
    let closing = match inner_start.find('}') {
        Some(c) => c,
        None => return Ok(None),
    };
    let inner = &inner_start[..closing];
    if inner.len() >= 128 {
        return Err(());
    }

    let val = if is_be_placeholder(inner) {
        render_be_format(inner, use_short, ctx)?
    } else {
        match render_keyword(inner, use_short, ctx, now_tm)? {
            Some(v) => v,
            None => return Ok(None),
        }
    };

    Ok(Some((val, closing + 1)))
}

fn render_template_url(url: &str, ctx: &SeekParseResult) -> Result<String, ()> {
    let now_tm = timezone::gmtime(ctx.now_utc).ok_or(())?;
    let mut out = String::new();
    let bytes = url.as_bytes();
    let mut p = 0usize;
    while p < bytes.len() {
        let dollar = bytes[p] == b'$' && p + 1 < bytes.len() && bytes[p + 1] == b'{';
        let plain = bytes[p] == b'{' && (p == 0 || bytes[p - 1] != b'$');
        if dollar || plain {
            let inner = &url[p + if dollar { 2 } else { 1 }..];
            match render_placeholder(inner, !dollar, ctx, &now_tm)? {
                Some((val, consumed)) => {
                    if out.len() + val.len() >= 1 << 20 {
                        logger(LogLevel::Error, "Resolved URL too long");
                        return Err(());
                    }
                    out.push_str(&val);
                    p += (if dollar { 2 } else { 1 }) + consumed;
                    continue;
                }
                None => {}
            }
        }
        out.push(url[p..].chars().next().ok_or(())?);
        p += url[p..].chars().next().ok_or(())?.len_utf8();
    }
    Ok(out)
}

/// Resolve a template URL against the parsed seek values
/// (port of url_template_resolve).
pub fn url_template_resolve(url: &str, parse_result: &SeekParseResult) -> Result<String, ()> {
    if !parse_result.has_seek {
        return Ok(url.to_string());
    }
    if parse_result.has_begin && !parse_result.begin_parsed {
        logger(
            LogLevel::Error,
            &format!(
                "Failed to parse begin time '{}' for template",
                parse_result.begin_str
            ),
        );
        return Err(());
    }
    if parse_result.has_end && !parse_result.end_parsed {
        logger(
            LogLevel::Error,
            &format!(
                "Failed to parse end time '{}' for template",
                parse_result.end_str
            ),
        );
        return Err(());
    }
    render_template_url(url, parse_result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(begin: &str, end: &str, tz: i32) -> SeekParseResult {
        let mut c = SeekParseResult::default();
        c.has_seek = true;
        c.tz_offset_seconds = tz;
        c.now_utc = timezone::now_utc();
        c.begin_str = begin.to_string();
        c.end_str = end.to_string();
        c.has_begin = !begin.is_empty();
        c.has_end = !end.is_empty();
        if let Ok(b) = timezone::parse_to_utc(begin, tz, 0) {
            c.begin_utc = b;
            c.begin_parsed = true;
            c.begin_tm_utc = timezone::gmtime(b).unwrap();
            let local = timezone::gmtime(b + tz as i64).unwrap();
            c.begin_tm_local = local;
        }
        if let Ok(e) = timezone::parse_to_utc(end, tz, 0) {
            c.end_utc = e;
            c.end_parsed = true;
            c.end_tm_utc = timezone::gmtime(e).unwrap();
            let local = timezone::gmtime(e + tz as i64).unwrap();
            c.end_tm_local = local;
        }
        c
    }

    #[test]
    fn has_placeholders() {
        assert!(url_template_has_placeholders("http://x/{utc}-{utcend}/index.m3u8"));
        assert!(url_template_has_placeholders("http://x/${start}yyyy${end}"));
        assert!(url_template_has_placeholders("http://x/{(b)yyyyMMddTHHmmssZ}"));
        assert!(!url_template_has_placeholders("http://x/plain"));
        assert!(!url_template_has_placeholders("http://x/{unknown}"));
    }

    #[test]
    fn analyze_range_template() {
        let a = url_template_analyze("http://x/{utc}-{utcend}/index.m3u8").unwrap();
        assert!(a.needs_begin && a.needs_end);
        assert_eq!(a.begin_template, "{utc}");
        assert_eq!(a.end_template, "{utcend}");
    }

    #[test]
    fn analyze_query_template() {
        let a = url_template_analyze("http://x/live.m3u8?playseek={utc}-{utcend}").unwrap();
        assert!(a.needs_begin && a.needs_end);
        assert_eq!(a.begin_template, "{utc}");
        assert_eq!(a.end_template, "{utcend}");
        assert_eq!(a.seek_param_name, "playseek");
    }

    #[test]
    fn resolve_components() {
        let c = ctx("20250930150000", "20250930160000", 8 * 3600);
        // "${}" uses the LONG component names (like the C implementation and
        // the documented catchup-source syntax); "|UTC" forces UTC rendering.
        let out = url_template_resolve(
            "http://h/live/${(b)yyyyMMddTHHmmssZ|UTC}/${(e)yyyyMMddTHHmmssZ|UTC}.m3u8",
            &c,
        )
        .unwrap();
        assert_eq!(out, "http://h/live/20250930T070000Z/20250930T080000Z.m3u8");
        // Without "|UTC" the local clock face is rendered: 15:00 +08.
        let out = url_template_resolve("http://h/live/${(b)yyyyMMddTHHmmssZ}.ts", &c).unwrap();
        assert_eq!(out, "http://h/live/20250930T150000Z.ts");
    }

    #[test]
    fn resolve_keywords() {
        let mut c = ctx("1696089600", "1696093200", 0);
        // {timestamp} is the current epoch (KEYWORD_NOW_EPOCH in the C code)
        c.now_utc = 1696089600;
        let out = url_template_resolve("http://h/{timestamp}?duration={duration}", &c).unwrap();
        assert_eq!(out, format!("http://h/1696089600?duration=3600"));
    }

    #[test]
    fn resolve_short_pattern() {
        let c = ctx("20250930150000", "20250930160000", 8 * 3600);
        let out = url_template_resolve("http://h/{(b)Y-m-d}.ts", &c).unwrap();
        assert_eq!(out, "http://h/2025-09-30.ts");
    }
}
