//! A sealed bid: an amount encrypted to the key of an auction, which the wardens hold.
//!
//! A bidder picks `r`, sends `R = r·G`, and hides the amount under a key hashed from `D = r·P = s·R`. Once the wardens
//! release `s`, anyone opens the bid. The key depends on the bidder as well, so a copy of another's bid does not open.
use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::Scalar;
use sha2::{Digest as _, Sha256};
use wardens_core::AccountId;

#[derive(BorshSerialize, BorshDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sealed {
    /// `R`.
    pub ephemeral: [u8; 32],
    pub amount: [u8; 16],
    /// Shows that the amount is the one that was sealed.
    pub tag: [u8; 16],
}

/// Seals a bid of `amount` by `bidder` to the auction's key. `random` is 64 random bytes, for this bid alone. `None` if
/// `key` is not a point.
pub fn seal(key: &[u8; 32], bidder: &AccountId, amount: u128, random: &[u8; 64]) -> Option<Sealed> {
    let point = CompressedEdwardsY(*key).decompress()?;
    let scalar = Scalar::from_bytes_mod_order_wide(random);
    let ephemeral = EdwardsPoint::mul_base(&scalar).compress().to_bytes();
    let (pad, tag_key) = keys(key, bidder, &ephemeral, &(point * scalar));
    let amount = amount.to_le_bytes();
    Some(Sealed { ephemeral, amount: xor(amount, pad), tag: tag(&tag_key, &amount) })
}

/// What `bidder` bid, given the auction's `secret`. `None` if it is no bid of theirs.
pub fn open(secret: &Scalar, key: &[u8; 32], bidder: &AccountId, sealed: &Sealed) -> Option<u128> {
    let point = CompressedEdwardsY(sealed.ephemeral).decompress()?;
    // Everyone has the secret by now, so this may take a time that depends on it.
    let shared = EdwardsPoint::vartime_double_scalar_mul_basepoint(secret, &point, &Scalar::ZERO);
    let (pad, tag_key) = keys(key, bidder, &sealed.ephemeral, &shared);
    let amount = xor(sealed.amount, pad);
    (tag(&tag_key, &amount) == sealed.tag).then(|| u128::from_le_bytes(amount))
}

/// The secret, if it is the one of `key`.
pub fn secret_of(key: &[u8; 32], secret: &[u8; 32]) -> Option<Scalar> {
    let scalar = Option::<Scalar>::from(Scalar::from_canonical_bytes(*secret))?;
    (EdwardsPoint::mul_base(&scalar).compress().as_bytes() == key).then_some(scalar)
}

fn keys(key: &[u8; 32], bidder: &AccountId, ephemeral: &[u8; 32], shared: &EdwardsPoint) -> ([u8; 16], [u8; 32]) {
    let shared = shared.compress();
    let parts = [key, bidder, ephemeral, shared.as_bytes()];
    let derive = |domain: &[u8]| -> [u8; 32] {
        parts.iter().fold(Sha256::new().chain_update(domain), |hash, part| hash.chain_update(part)).finalize().into()
    };
    let pad = derive(b"wardens-auction/v1/pad");
    (pad[..16].try_into().expect("16 bytes"), derive(b"wardens-auction/v1/tag"))
}

fn tag(key: &[u8; 32], amount: &[u8; 16]) -> [u8; 16] {
    let hash = Sha256::new().chain_update(key).chain_update(amount).finalize();
    hash[..16].try_into().expect("16 bytes")
}

fn xor(one: [u8; 16], other: [u8; 16]) -> [u8; 16] {
    core::array::from_fn(|i| one[i] ^ other[i])
}
