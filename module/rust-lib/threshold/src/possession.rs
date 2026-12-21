//! A warden's proof that it still holds its shares of some secrets, without showing them.
//!
//! The proof is for one sum of the shares, weighted by hashes of the question. The weights are new each time, so a warden
//! that lost a share cannot answer from sums it kept, and the proof's size does not depend on how many secrets it covers.
use alloc::vec::Vec;

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use curve25519_dalek::Scalar;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::hash::Hash;
use crate::{KeyPackage, Point, Schnorr, SecretId};

fn weight(question: &[u8; 32], secret: &SecretId) -> Scalar {
    Hash::new("possession").bytes(question).bytes(secret).scalar()
}

/// `question` tells this question from every other and must not be known long before it is asked.
pub fn prove<R: RngCore + CryptoRng>(question: &[u8; 32], shares: &[(SecretId, &KeyPackage)], rng: &mut R) -> Schnorr {
    let mut sum = Zeroizing::new(Scalar::ZERO);
    for (secret, share) in shares {
        *sum += weight(question, secret) * *Zeroizing::new(share.signing_share().to_scalar());
    }
    Schnorr::prove(question, &sum, &Point::base(&sum), rng)
}

/// The same for whoever has a whole secret `s`, rather than shares of it: a proof that checks against `P` as [`verify`]
/// checks one against a seat's `Y_i`.
pub fn prove_whole<R: RngCore + CryptoRng>(question: &[u8; 32], secret: &SecretId, s: &Scalar, rng: &mut R) -> Schnorr {
    let weighted = Zeroizing::new(weight(question, secret) * s);
    Schnorr::prove(question, &weighted, &Point::base(&weighted), rng)
}

/// `publics` are the seat's public shares `Y_i` of the secrets asked about.
pub fn verify(question: &[u8; 32], publics: &[(SecretId, Point)], proof: &Schnorr) -> bool {
    let weights: Vec<_> = publics.iter().map(|(secret, _)| weight(question, secret)).collect();
    let sum = EdwardsPoint::vartime_multiscalar_mul(&weights, publics.iter().map(|(_, public)| public.element()));
    let sum = Point::new(sum);
    !sum.is_identity() && proof.verify(question, &sum)
}
