//! Auth-log patterns, hand-written to behave exactly like the C# regexes
//! (no regex engine in the binary):
//!   FailedLogin  (Failed password|Invalid user|authentication failure).*?(?:from|rhost=)\s*(?<ip>[0-9a-fA-F:.]+)
//!   AcceptedRoot Accepted \S+ for root from (?<ip>[0-9a-fA-F:.]+)
//!   NewAccount   (useradd|adduser|usermod).*(new user|add '|to group 'sudo'|to group 'wheel')

fn is_ip_char(c: char) -> bool {
    c.is_ascii_hexdigit() || c == ':' || c == '.'
}

fn ip_run(text: &str) -> &str {
    let end = text.find(|c: char| !is_ip_char(c)).unwrap_or(text.len());
    &text[..end]
}

/// Byte offsets of every occurrence of `needle` in `haystack`.
fn occurrences<'a>(haystack: &'a str, needle: &'a str) -> impl Iterator<Item = usize> + 'a {
    haystack.match_indices(needle).map(|(i, _)| i)
}

pub fn failed_login_ip(line: &str) -> Option<String> {
    const MARKERS: [&str; 3] = ["Failed password", "Invalid user", "authentication failure"];
    // Regex semantics: leftmost start position; at a position, alternatives in order.
    let mut starts: Vec<(usize, usize)> = MARKERS
        .iter()
        .enumerate()
        .flat_map(|(order, marker)| occurrences(line, marker).map(move |i| (i, order)))
        .collect();
    starts.sort();
    for (start, order) in starts {
        let after = start + MARKERS[order].len();
        // Lazy `.*?`: the first "from" or "rhost=" (whichever comes first) that
        // is followed by optional whitespace and at least one IP character.
        let mut anchors: Vec<(usize, usize)> = occurrences(&line[after..], "from")
            .map(|i| (after + i, 4))
            .chain(occurrences(&line[after..], "rhost=").map(|i| (after + i, 6)))
            .collect();
        anchors.sort();
        for (anchor, length) in anchors {
            let rest = line[anchor + length..].trim_start_matches(char::is_whitespace);
            let ip = ip_run(rest);
            if !ip.is_empty() {
                return Some(ip.to_string());
            }
        }
    }
    None
}

pub fn accepted_root_ip(line: &str) -> Option<String> {
    for start in occurrences(line, "Accepted ") {
        let rest = &line[start + "Accepted ".len()..];
        let token_end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if token_end == 0 {
            continue;
        }
        if let Some(tail) = rest[token_end..].strip_prefix(" for root from ") {
            let ip = ip_run(tail);
            if !ip.is_empty() {
                return Some(ip.to_string());
            }
        }
    }
    None
}

pub fn is_account_change(line: &str) -> bool {
    const FIRST: [&str; 3] = ["useradd", "adduser", "usermod"];
    const SECOND: [&str; 4] = ["new user", "add '", "to group 'sudo'", "to group 'wheel'"];
    let Some(end) = FIRST.iter().filter_map(|t| line.find(t).map(|i| i + t.len())).min() else { return false };
    SECOND.iter().any(|t| line[end..].contains(t))
}

#[cfg(test)]
mod tests {
    #[derive(serde::Deserialize)]
    struct Golden {
        auth: Vec<Case>,
    }
    #[derive(serde::Deserialize)]
    struct Case {
        line: String,
        failed_ip: Option<String>,
        root_ip: Option<String>,
        account: bool,
    }

    #[test]
    fn matches_csharp_regexes() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../core/tests/golden/golden.json")).unwrap();
        let golden: Golden = serde_json::from_str(&text).unwrap();
        assert!(golden.auth.len() >= 10);
        for case in golden.auth {
            assert_eq!(super::failed_login_ip(&case.line), case.failed_ip, "failed: {}", case.line);
            assert_eq!(super::accepted_root_ip(&case.line), case.root_ip, "root: {}", case.line);
            assert_eq!(super::is_account_change(&case.line), case.account, "account: {}", case.line);
        }
    }
}
