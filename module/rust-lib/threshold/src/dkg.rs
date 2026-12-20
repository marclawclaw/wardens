//! Distributed key generation: Pedersen's, with proofs of knowledge and public complaints.
//!
//! Each dealer shares a random scalar; a secret is the sum over the qualified dealers, which no one knows. Dealers are
//! the seats that were READY, but shares go to every seat: one that was away collects its own from the transcript.
//!
//! 1. Dealers send [`deal`]s.
//! 2. Seats [`qualify`] the deals without complaints, and send [`Round::complaints`] or an acknowledgement.
//! 3. Everyone [`qualify`]s again with the complaints, and computes [`public_packages`]; each seat, its
//!    [`key_packages`].
//!
//! A dealer at fault for one secret is out for the whole batch, because the evidence against it opens everything it
//! sent the complaining seat.
//!
//! Like every Pedersen DKG, a dealer that sees the others' deals first can withdraw and so choose between a few public
//! keys. It learns nothing about the secret from that.
use alloc::vec::Vec;

use curve25519_dalek::Scalar;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::dealing::Constants;
use crate::group::{evaluate, key_package, public_package};
use crate::{
    Complaint, Deal, EncryptionSecret, Error, KeyPackage, Operation, PublicKeyPackage, Qualified, Round, Seat,
};

pub fn deal<R: RngCore + CryptoRng>(round: &Round, dealer: Seat, rng: &mut R) -> Result<Deal, Error> {
    round.expect(Operation::Dkg)?;
    round.recipients.params().check_seat(dealer)?;
    let constants: Vec<_> = round.secrets.iter().map(|_| Zeroizing::new(Scalar::random(rng))).collect();
    round.deal(dealer, &constants, true, rng)
}

/// Needs `t` sound deals, so that at least one is from an honest dealer while fewer than `t` wardens collude.
pub fn qualify(round: &Round, deals: &[Deal], complaints: &[Complaint]) -> Result<Qualified, Error> {
    round.expect(Operation::Dkg)?;
    let params = round.recipients.params();
    let constants = |dealer| params.check_seat(dealer).is_ok().then_some(Constants::Fresh);
    round.qualify(deals, complaints, constants).require(params.t())
}

/// `P` and every `Y_i`, for each secret.
pub fn public_packages(round: &Round, qualified: &Qualified) -> Result<Vec<PublicKeyPackage>, Error> {
    let params = round.recipients.params();
    (0..round.secrets.len())
        .map(|item| {
            let sum = qualified.sum(item, params.t());
            public_package(sum[0], params.seats().map(|seat| evaluate(&sum, seat)), params)
        })
        .collect()
}

/// `seat`'s share of each secret. The inner error is evidence against a dealer that nobody had complained about:
/// qualify again with it.
pub fn key_packages<R: RngCore + CryptoRng>(
    round: &Round,
    qualified: &Qualified,
    publics: &[PublicKeyPackage],
    seat: Seat,
    key: &EncryptionSecret,
    rng: &mut R,
) -> Result<Result<Vec<KeyPackage>, Complaint>, Error> {
    if publics.len() != round.secrets.len() {
        return Err(Error::InvalidBatch);
    }
    let shares = match round.collect(qualified, seat, key, rng)? {
        Ok(shares) => shares,
        Err(complaint) => return Ok(Err(complaint)),
    };
    publics
        .iter()
        .zip(&shares)
        .map(|(public, share)| key_package(public, seat, share))
        .collect::<Result<_, _>>()
        .map(Ok)
}
