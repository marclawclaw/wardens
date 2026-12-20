use sha2::{Digest, Sha256};

/// SHA-256 over fields that each carry their length, under a domain.
pub(crate) fn hash(domain: &str, fields: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for field in [b"wardens/v1", domain.as_bytes()].iter().chain(fields) {
        hash.update((field.len() as u64).to_le_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}
