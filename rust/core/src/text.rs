//! String helpers that mirror the C# `Clean` / `Sanitize` methods.

/// `char.IsControl`: C0 (U+0000–U+001F) and C1 (U+007F–U+009F).
pub fn is_control(c: char) -> bool {
    let code = c as u32;
    code <= 0x1F || (0x7F..=0x9F).contains(&code)
}

/// `string.IsNullOrWhiteSpace` (the empty string counts as whitespace).
pub fn is_null_or_whitespace(value: Option<&str>) -> bool {
    value.map_or(true, |s| s.chars().all(char::is_whitespace))
}

/// Truncates to at most `max_units` UTF-16 code units (.NET string length).
/// A surrogate pair is never split: it is dropped whole when it does not fit.
pub fn truncate_utf16(value: &str, max_units: usize) -> String {
    let mut units = 0usize;
    let mut end = value.len();
    for (index, c) in value.char_indices() {
        let width = c.len_utf16();
        if units + width > max_units {
            end = index;
            break;
        }
        units += width;
    }
    value[..end].to_string()
}

pub fn utf16_len(value: &str) -> usize {
    value.chars().map(char::len_utf16).sum()
}

/// `Clean(value, maxLength)`: empty for null/whitespace, control characters
/// removed (tab kept when `keep_tab`), then truncated.
pub fn clean(value: Option<&str>, max_units: usize, keep_tab: bool) -> String {
    if is_null_or_whitespace(value) {
        return String::new();
    }
    let filtered: String = value
        .unwrap_or_default()
        .chars()
        .filter(|c| !is_control(*c) || (keep_tab && *c == '\t'))
        .collect();
    if utf16_len(&filtered) <= max_units {
        filtered
    } else {
        truncate_utf16(&filtered, max_units)
    }
}

/// `Clean` variant used by telemetry, incidents and the risk engine.
pub fn clean_keep_tab(value: &str, max_units: usize) -> String {
    clean(Some(value), max_units, true)
}

/// Case-insensitive (ASCII) equality, the practical equivalent of
/// `StringComparison.OrdinalIgnoreCase` for BastionOps identifiers.
pub fn eq_ci(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Distinct by case-insensitive comparison, keeping first occurrences.
pub fn distinct_ci(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        if !out.iter().any(|existing| eq_ci(existing, &value)) {
            out.push(value);
        }
    }
    out
}
