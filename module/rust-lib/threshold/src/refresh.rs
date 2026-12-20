//! Refresh: new shares of the same secrets (Herzberg et al., proactive secret sharing).
//!
//! Dealers share zero, and every seat adds what it receives to its share. The old shares and the new ones lie on
//! different polynomials, so an old share is worth nothing with new ones. Wardens must delete the old.
//!
//! The steps are those of [`crate::dkg`]. A constant term other than zero would move `P`, so it disqualifies its dealer.
use alloc::vec::Vec;

use curve25519_dalek::traits::IsIdentity;
use curve25519_dalek::Scalar;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::dealing::Constants;
use crate::group::{self, evaluate, key_package, public_package, public_share, seat_of};
use crate::{
    Complaint, Deal, EncryptionSecret, Error, KeyPackage, Operation, PublicKeyPackage, Qualified, Round, Seat,
};

pub fn deal<R: RngCore + CryptoRng>(round: &Round, dealer: Seat, rng: &mut R) -> Result<Deal, Error> {
    round.expect(Operation::Refresh)?;
    round.recipients.params().check_seat(dealer)?;
    let constants: Vec<_> = round.secrets.iter().map(|_| Zeroizing::new(Scalar::ZERO)).collect();
    round.deal(dealer, &constants, false, rng)
}

/// Needs `t` sound deals, so that at least one dealer's polynomial stays unknown to fewer than `t` colluders.
pub fn qualify(round: &Round, deals: &[Deal], complaints: &[Complaint]) -> Result<Qualified, Error> {
    round.expect(Operation::Refresh)?;
    let params = round.recipients.params();
    let constants = |dealer| params.check_seat(dealer).is_ok().then_some(Constants::Zero);
    round.qualify(deals, complaints, constants).require(params.t())
}

/// Each secret's new public data: the same `P`, new `Y_i`. `old` is in the round's order.
pub fn public_packages(
    round: &Round,
    qualified: &Qualified,
    old: &[PublicKeyPackage],
) -> Result<Vec<PublicKeyPackage>, Error> {
    round.expect(Operation::Refresh)?;
    let params = round.recipients.params();
    if old.len() != round.secrets.len() {
        return Err(Error::InvalidBatch);
    }
    let sums = qualified.sums(round)?;
    old.iter()
        .zip(&sums)
        .map(|(old, sum)| {
            if group::params(old)? != *params {
                return Err(Error::InvalidParams);
            }
            if !sum[0].is_identity() {
                return Err(Error::Inconsistent);
            }
            let shares = params
                .seats()
                .map(|seat| Ok(public_share(old, seat)?.element() + evaluate(sum, seat)))
                .collect::<Result<Vec<_>, Error>>()?;
            public_package(old.verifying_key().to_element(), shares.into_iter(), params)
        })
        .collect()
}

/// The owner's new share of each secret. `old_publics` and `publics` are the data before and after. The inner error is
/// as in [`crate::dkg::key_packages`].
pub fn key_packages<R: RngCore + CryptoRng>(
    round: &Round,
    qualified: &Qualified,
    old_publics: &[PublicKeyPackage],
    publics: &[PublicKeyPackage],
    old: &[KeyPackage],
    key: &EncryptionSecret,
    rng: &mut R,
) -> Result<Result<Vec<KeyPackage>, Complaint>, Error> {
    let batch = round.secrets.len();
    if old.len() != batch || publics.len() != batch || old_publics.len() != batch {
        return Err(Error::InvalidBatch);
    }
    let seat: Seat = seat_of(&old_publics[0], &old[0])?;
    for (public, old) in old_publics.iter().zip(old) {
        if seat_of(public, old)? != seat {
            return Err(Error::InvalidSeat);
        }
    }
    let updates = match round.collect(qualified, seat, key, rng)? {
        Ok(updates) => updates,
        Err(complaint) => return Ok(Err(complaint)),
    };
    let packages = publics.iter().zip(old).zip(&updates).map(|((public, old), update)| {
        let share = Zeroizing::new(old.signing_share().to_scalar() + **update);
        key_package(public, seat, &share)
    });
    packages.collect::<Result<_, _>>().map(Ok)
}
