//! nftables isolation ruleset (pure; byte-identical to the C# BuildRuleset).

use std::net::IpAddr;

pub const TABLE_FAMILY: &str = "inet";
pub const TABLE_NAME: &str = "bastionops_isolation";

/// Builds the isolation table. Addresses are parsed (never pasted as text),
/// so nothing from the configuration can inject nft syntax.
pub fn build(allow_addresses: &[String]) -> (String, Vec<String>) {
    let mut rejected = Vec::new();
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for raw in allow_addresses {
        let candidate = raw.trim();
        match candidate.parse::<IpAddr>() {
            Ok(IpAddr::V4(a)) => v4.push(a.to_string()),
            Ok(IpAddr::V6(a)) => v6.push(a.to_string()),
            Err(_) if !candidate.is_empty() => {
                rejected.push(bastionops_core::text::truncate_utf16(candidate, 64));
            }
            Err(_) => {}
        }
    }

    let mut out = format!("table {TABLE_FAMILY} {TABLE_NAME} {{\n");
    for (chain, hook, iface, direction) in [("input", "input", "iif", "saddr"), ("output", "output", "oif", "daddr")] {
        out.push_str(&format!("  chain {chain} {{\n"));
        out.push_str(&format!("    type filter hook {hook} priority -200; policy drop;\n"));
        out.push_str(&format!("    {iface} \"lo\" accept\n"));
        if !v4.is_empty() {
            out.push_str(&format!("    ip {direction} {{ {} }} accept\n", v4.join(", ")));
        }
        if !v6.is_empty() {
            out.push_str(&format!("    ip6 {direction} {{ {} }} accept\n", v6.join(", ")));
        }
        out.push_str("  }\n");
    }
    out.push_str("}\n");
    (out, rejected)
}

#[cfg(test)]
mod tests {
    #[derive(serde::Deserialize)]
    struct Golden {
        ruleset: Vec<Case>,
    }
    #[derive(serde::Deserialize)]
    struct Case {
        allow: Vec<String>,
        ruleset: String,
        rejected: Vec<String>,
    }

    #[test]
    fn matches_csharp_ruleset() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../core/tests/golden/golden.json")).unwrap();
        let golden: Golden = serde_json::from_str(&text).unwrap();
        for case in golden.ruleset {
            let (ruleset, rejected) = super::build(&case.allow);
            assert_eq!(ruleset, case.ruleset.replace("\r\n", "\n"), "allow {:?}", case.allow);
            assert_eq!(rejected, case.rejected);
        }
    }
}
