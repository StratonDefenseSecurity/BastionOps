//! Parsing of `/proc/net/{tcp,tcp6,udp,udp6}` (pure).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// `ADDR:PORT` in the little-endian hex format of /proc/net. Each 32-bit
/// group is stored in host byte order.
pub fn parse_endpoint(value: &str) -> Option<(IpAddr, u16)> {
    let (hex, port) = value.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    if hex.len() % 2 != 0 {
        return None;
    }
    let mut bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16)).collect::<Result<_, _>>().ok()?;
    for group in bytes.chunks_mut(4) {
        group.reverse();
    }
    let address = match bytes.len() {
        4 => IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])),
        16 => {
            let mut array = [0u8; 16];
            array.copy_from_slice(&bytes);
            IpAddr::V6(Ipv6Addr::from(array))
        }
        _ => return None,
    };
    Some((address, port))
}

/// One socket line: local, remote and the hex state ("0A" = LISTEN, "01" = ESTABLISHED).
pub fn parse_line(line: &str) -> Option<((IpAddr, u16), (IpAddr, u16), String)> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 {
        return None;
    }
    Some((parse_endpoint(parts[1])?, parse_endpoint(parts[2])?, parts[3].to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_and_ipv6() {
        assert_eq!(parse_endpoint("0100007F:0016"), Some((IpAddr::V4(Ipv4Addr::LOCALHOST), 22)));
        assert_eq!(parse_endpoint("00000000000000000000000001000000:0050"), Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 80)));
        assert_eq!(parse_endpoint("0500000A:115C"), Some((IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 4444)));
        assert_eq!(parse_endpoint("zz:1"), None);
    }

    #[test]
    fn socket_line() {
        let line = "   0: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0";
        let (local, remote, state) = parse_line(line).unwrap();
        assert_eq!(local.1, 3306);
        assert_eq!(remote.1, 0);
        assert_eq!(state, "0A");
    }
}
