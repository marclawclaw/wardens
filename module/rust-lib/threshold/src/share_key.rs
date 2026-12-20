//! A warden's proof that it knows the private part of its share key, made when it registers.
//!
//! Without it a warden could register a key made from another's, and shares encrypted to one could be read through the
//! other.
use rand_core::{CryptoRng, RngCore};

use crate::hash::Hash;
use crate::{EncryptionSecret, Point, Schnorr};

/// `owner` is whatever tells the warden apart, everywhere: its account and the program's.
fn context(owner: &[&[u8; 32]; 2]) -> [u8; 32] {
    Hash::new("share-key").bytes(owner[0]).bytes(owner[1]).digest()
}

pub fn prove<R: RngCore + CryptoRng>(owner: &[&[u8; 32]; 2], key: &EncryptionSecret, rng: &mut R) -> Schnorr {
    Schnorr::prove(&context(owner), &key.0, &key.public(), rng)
}

pub fn verify(owner: &[&[u8; 32]; 2], key: &Point, proof: &Schnorr) -> bool {
    !key.is_identity() && proof.verify(&context(owner), key)
}
