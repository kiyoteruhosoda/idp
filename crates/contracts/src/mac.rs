//! Keyed HMAC-SHA256 in one place.
//!
//! `Hmac::new_from_slice` returns a `Result` because the trait behind it also serves MACs with a
//! fixed key size. HMAC itself takes a key of any length (RFC 2104 §2), so the error cannot
//! happen; that fact is stated once here instead of at every call site.

use hmac::{Hmac, KeyInit};
use sha2::Sha256;

pub type HmacSha256 = Hmac<Sha256>;

/// An HMAC-SHA256 keyed with `key`. Feed it with `hmac::Mac::update`.
#[expect(
    clippy::expect_used,
    reason = "HMAC takes a key of any length (RFC 2104), so new_from_slice cannot fail"
)]
pub fn hmac_sha256(key: &[u8]) -> HmacSha256 {
    HmacSha256::new_from_slice(key).expect("HMAC accepts any key length")
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::Mac;

    #[test]
    fn keys_of_any_length_are_accepted() {
        for len in [0usize, 1, 32, 64, 65, 1000] {
            let mut mac = hmac_sha256(&vec![7u8; len]);
            mac.update(b"message");
            assert_eq!(mac.finalize().into_bytes().len(), 32);
        }
    }
}
