//! Domain-separated hashing to digests and scalars, over SHA-256 because RISC Zero accelerates it.
use curve25519_dalek::Scalar;
use sha2::{Digest, Sha256};

use crate::Point;

pub(crate) struct Hash(Sha256);

impl Hash {
    pub fn new(domain: &str) -> Self {
        Self(Sha256::new()).bytes(b"wardens/v1").bytes(domain.as_bytes())
    }

    /// Every field carries its length, so no two sequences of fields hash alike.
    pub fn bytes(mut self, bytes: &[u8]) -> Self {
        self.0.update((bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
        self
    }

    pub fn point(self, point: &Point) -> Self {
        self.bytes(point.as_bytes())
    }

    pub fn number(self, number: u64) -> Self {
        self.bytes(&number.to_le_bytes())
    }

    pub fn digest(self) -> [u8; 32] {
        self.0.finalize().into()
    }

    /// 512 bits reduced modulo the group order, so the result is uniform.
    pub fn scalar(self) -> Scalar {
        let digest = self.digest();
        let mut wide = [0u8; 64];
        for (i, half) in wide.as_chunks_mut::<32>().0.iter_mut().enumerate() {
            half.copy_from_slice(&Sha256::new().chain_update(digest).chain_update([i as u8]).finalize());
        }
        Scalar::from_bytes_mod_order_wide(&wide)
    }
}
