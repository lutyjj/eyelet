//! Opaque 256-bit random tokens and their SHA-256 hashes.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

/// Generates a 256-bit random token encoded as 43 unpadded base64url characters.
///
/// # Panics
///
/// Panics only if the operating system CSPRNG fails.
#[must_use]
pub fn new_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS CSPRNG should provide 32 random bytes");
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 digest of a token string, stored in SQLite instead of the plaintext secret.
#[must_use]
pub fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_carry_256_bits_in_url_safe_text() {
        let first = new_token();
        let second = new_token();
        assert_eq!(first.len(), 43);
        assert_ne!(first, second);
        assert_eq!(URL_SAFE_NO_PAD.decode(&first).unwrap().len(), 32);
    }

    #[test]
    fn hashes_tokens_with_sha256() {
        let digest = token_hash("secret");
        assert_eq!(digest.len(), 32);
        assert_eq!(digest, token_hash("secret"));
        assert_ne!(digest, token_hash("other"));
    }
}
