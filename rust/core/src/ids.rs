//! Random identifiers in .NET `Guid.ToString("N")` shape (32 lowercase hex).

pub fn guid_n() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::getrandom(&mut bytes).is_err() {
        // Extremely unlikely; fall back to time + pid so IDs stay unique enough.
        let now = crate::time::Timestamp::now().ticks as u128;
        let mixed = now ^ ((std::process::id() as u128) << 64);
        bytes.copy_from_slice(&mixed.to_le_bytes());
    }
    bytes[6] = (bytes[6] & 0x0F) | 0x40; // version 4
    bytes[8] = (bytes[8] & 0x3F) | 0x80; // RFC 4122 variant
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn shape() {
        let id = super::guid_n();
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_ne!(id, super::guid_n());
    }
}
