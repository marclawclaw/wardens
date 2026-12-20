//! What a warden proves with its share key.
//!
//! When it registers, that it knows the private part. Without that a warden could register a key made from another's, and
//! shares encrypted to one could be read through the other.
//!
//! When it deals, that the deal is its own: [`sign`].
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

fn signed(message: &[u8; 32]) -> [u8; 32] {
    Hash::new("share-key-signature").bytes(message).digest()
}

/// Signs a digest that names everything the signature is for.
pub fn sign<R: RngCore + CryptoRng>(message: &[u8; 32], key: &EncryptionSecret, rng: &mut R) -> Schnorr {
    Schnorr::prove(&signed(message), &key.0, &key.public(), rng)
}

pub fn signature_holds(message: &[u8; 32], key: &Point, signature: &Schnorr) -> bool {
    !key.is_identity() && signature.verify(&signed(message), key)
}
