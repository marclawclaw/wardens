//! Schnorr proofs of knowledge and of equal discrete logarithms, made non-interactive with a hash that covers the
//! context they are made for.
use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use curve25519_dalek::Scalar;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::hash::Hash;
use crate::{Point, WireScalar};

/// A nonce from fresh randomness and everything the proof covers: a broken generator alone does not repeat one.
fn nonce<R: RngCore + CryptoRng>(secret: &Scalar, statement: &[u8; 32], rng: &mut R) -> Zeroizing<Scalar> {
    let mut random = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *random);
    Zeroizing::new(Hash::new("nonce").bytes(secret.as_bytes()).bytes(statement).bytes(&*random).scalar())
}

/// Proof of knowledge of `x` with `X = x·G`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Schnorr {
    challenge: WireScalar,
    response: WireScalar,
}

impl Schnorr {
    fn statement(context: &[u8; 32], public: &Point) -> [u8; 32] {
        Hash::new("schnorr").bytes(context).point(public).digest()
    }

    fn challenge(statement: &[u8; 32], commitment: EdwardsPoint) -> Scalar {
        Hash::new("schnorr-challenge").bytes(statement).point(&Point::new(commitment)).scalar()
    }

    pub(crate) fn prove<R: RngCore + CryptoRng>(
        context: &[u8; 32],
        secret: &Scalar,
        public: &Point,
        rng: &mut R,
    ) -> Self {
        let statement = Self::statement(context, public);
        let nonce = nonce(secret, &statement, rng);
        let challenge = Self::challenge(&statement, EdwardsPoint::mul_base(&nonce));
        Self { challenge: WireScalar(challenge), response: WireScalar(*nonce + challenge * secret) }
    }

    pub(crate) fn verify(&self, context: &[u8; 32], public: &Point) -> bool {
        let commitment =
            EdwardsPoint::vartime_double_scalar_mul_basepoint(&-self.challenge.0, public.element(), &self.response.0);
        Self::challenge(&Self::statement(context, public), commitment) == self.challenge.0
    }
}

/// Proof that one `x` gives both `X = x·G` and `Z = x·H`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Dleq {
    challenge: WireScalar,
    response: WireScalar,
}

impl Dleq {
    fn statement(context: &[u8; 32], public: &Point, base: &Point, value: &Point) -> [u8; 32] {
        Hash::new("dleq").bytes(context).point(public).point(base).point(value).digest()
    }

    fn challenge(statement: &[u8; 32], first: EdwardsPoint, second: EdwardsPoint) -> Scalar {
        Hash::new("dleq-challenge").bytes(statement).point(&Point::new(first)).point(&Point::new(second)).scalar()
    }

    pub(crate) fn prove<R: RngCore + CryptoRng>(
        context: &[u8; 32],
        secret: &Scalar,
        public: &Point,
        base: &Point,
        value: &Point,
        rng: &mut R,
    ) -> Self {
        let statement = Self::statement(context, public, base, value);
        let nonce = nonce(secret, &statement, rng);
        let challenge = Self::challenge(&statement, EdwardsPoint::mul_base(&nonce), base.element() * *nonce);
        Self { challenge: WireScalar(challenge), response: WireScalar(*nonce + challenge * secret) }
    }

    pub(crate) fn verify(&self, context: &[u8; 32], public: &Point, base: &Point, value: &Point) -> bool {
        let (challenge, response) = (self.challenge.0, self.response.0);
        let first = EdwardsPoint::vartime_double_scalar_mul_basepoint(&-challenge, public.element(), &response);
        let second = EdwardsPoint::vartime_multiscalar_mul([response, -challenge], [base.element(), value.element()]);
        Self::challenge(&Self::statement(context, public, base, value), first, second) == challenge
    }
}
