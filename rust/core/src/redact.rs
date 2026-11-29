//! Port of `ProcessCommandLineRedactor.Redact`: hides values after
//! password/token/secret/... keys in command lines before they are stored.

const KEYS: [&str; 7] = ["password", "passwd", "token", "secret", "api_key", "apikey", "cookie"];

pub fn redact(value: &str) -> String {
    if value.trim().is_empty() {
        return String::new();
    }
    let mut clean = value.to_string();
    for key in KEYS {
        let mut index = find_ci(&clean, key, 0);
        while let Some(i) = index {
            let Some(equals) = clean[i..].find('=').map(|p| p + i) else { break };
            let end = clean[equals + 1..].find(' ').map(|p| p + equals + 1).unwrap_or(clean.len());
            clean.replace_range(equals + 1..end, "<redacted>");
            index = find_ci(&clean, key, equals + 1);
        }
    }
    clean
}

/// ASCII case-insensitive search from a byte offset. The keys are ASCII, so
/// matches always fall on UTF-8 character boundaries.
fn find_ci(haystack: &str, needle: &str, start: usize) -> Option<usize> {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if start > h.len() || n.len() > h.len() {
        return None;
    }
    (start..=h.len() - n.len()).find(|&i| h[i..i + n.len()].eq_ignore_ascii_case(n))
}
