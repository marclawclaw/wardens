//! Reshare: a cohort hands its secrets to a successor, which may have another size and threshold.
//!
//! Old seat `i`, in a fixed set `S` of at least `t`, deals the successor a polynomial with constant term `λ_i·s_i`,
//! where `λ_i` is its Lagrange coefficient in `S`. These add up to `s`, so the sums the successor's seats receive are
//! shares of `s`. Anyone checks each constant term against `λ_i·Y_i`.
//!
//! The coefficients depend on `S`, so every seat of `S` must deal soundly. If one does not, [`Reshare::qualify`] names
//! it, and the run starts again with a set without it.
use alloc::vec::Vec;

use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::dealing::Constants;
use crate::group::{self, evaluate, interpolate_public, key_package, lagrange, public_key, public_package, seat_of};
use crate::{
    Complaint, Deal, EncryptionSecret, Error, Fault, KeyPackage, Operation, Point, PublicKeyPackage, Qualified, Round,
    Seat,
};

pub struct Reshare<'a> {
    round: &'a Round,
    old: &'a [PublicKeyPackage],
    dealers: Vec<Seat>,
}

impl<'a> Reshare<'a> {
    /// `round` has the old cohort in its scope and the successor as recipients. `old` is in the round's order, and
    /// `dealers` is `S`. Checks `Σ λ_i·Y_i = P` for every secret.
    pub fn new(round: &'a Round, old: &'a [PublicKeyPackage], mut dealers: Vec<Seat>) -> Result<Self, Error> {
        round.expect(Operation::Reshare)?;
        if old.len() != round.secrets.len() {
            return Err(Error::InvalidBatch);
        }
        dealers.sort_unstable();
        for package in old {
            let needed = group::params(package)?.t();
            if dealers.len() < needed {
                return Err(Error::NotEnough { needed, have: dealers.len(), faults: Vec::new() });
            }
            if interpolate_public(package, &dealers)? != public_key(package) {
                return Err(Error::Inconsistent);
            }
        }
        Ok(Self { round, old, dealers })
    }

    /// The old seat's deal, from its share of each secret.
    pub fn deal<R: RngCore + CryptoRng>(&self, keys: &[KeyPackage], rng: &mut R) -> Result<Deal, Error> {
        if keys.len() != self.old.len() {
            return Err(Error::InvalidBatch);
        }
        let dealer = seat_of(&self.old[0], &keys[0])?;
        let position = self.dealers.binary_search(&dealer).map_err(|_| Error::InvalidSeat)?;
        let coefficient = lagrange(&self.dealers, None)?[position];
        let constants = self
            .old
            .iter()
            .zip(keys)
            .map(|(public, key)| {
                if seat_of(public, key)? != dealer {
                    return Err(Error::InvalidSeat);
                }
                Ok(Zeroizing::new(coefficient * key.signing_share().to_scalar()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.round.deal(dealer, &constants, false, rng)
    }

    fn constants(&self, dealer: Seat) -> Option<Constants> {
        let position = self.dealers.binary_search(&dealer).ok()?;
        let coefficient = lagrange(&self.dealers, None).ok()?[position];
        let expected = self.old.iter().map(|package| {
            group::public_share(package, dealer).map(|share| Point::new(share.element() * coefficient)).ok()
        });
        Some(Constants::Fixed(expected.collect::<Option<_>>()?))
    }

    /// Those of the deals that are sound, whether or not they are all that it takes, for [`Round::complaints`].
    pub fn sound(&self, deals: &[Deal], complaints: &[Complaint]) -> Qualified {
        self.round.qualify(deals, complaints, |dealer| self.constants(dealer))
    }

    /// All of `S`, or [`Error::Blamed`] with the seats to leave out of the next attempt. Call it once the round's
    /// deadline is past: a seat that has not dealt yet counts as missing.
    pub fn qualify(&self, deals: &[Deal], complaints: &[Complaint]) -> Result<Qualified, Error> {
        let mut qualified = self.sound(deals, complaints);
        let silent = self.dealers.iter().filter(|seat| !deals.iter().any(|deal| deal.dealer == **seat));
        qualified.faults.extend(silent.map(|&seat| (seat, Fault::Missing)));
        if !qualified.faults.is_empty() {
            return Err(Error::Blamed(qualified.faults));
        }
        Ok(qualified)
    }

    /// The successor's public data for each secret: the same `P`, and its own `Y_i`.
    pub fn public_packages(&self, qualified: &Qualified) -> Result<Vec<PublicKeyPackage>, Error> {
        let params = self.round.recipients.params();
        let sums = qualified.sums(self.round)?;
        self.old
            .iter()
            .zip(&sums)
            .map(|(old, sum)| {
                if Point::new(sum[0]) != public_key(old) {
                    return Err(Error::Inconsistent);
                }
                public_package(sum[0], params.seats().map(|seat| evaluate(sum, seat)), params)
            })
            .collect()
    }

    /// A successor seat's share of each secret. The inner error is as in [`crate::dkg::key_packages`].
    pub fn key_packages<R: RngCore + CryptoRng>(
        &self,
        qualified: &Qualified,
        publics: &[PublicKeyPackage],
        seat: Seat,
        key: &EncryptionSecret,
        rng: &mut R,
    ) -> Result<Result<Vec<KeyPackage>, Complaint>, Error> {
        if publics.len() != self.old.len() {
            return Err(Error::InvalidBatch);
        }
        let shares = match self.round.collect(qualified, seat, key, rng)? {
            Ok(shares) => shares,
            Err(complaint) => return Ok(Err(complaint)),
        };
        let packages = publics.iter().zip(&shares).map(|(public, share)| key_package(public, seat, share));
        packages.collect::<Result<_, _>>().map(Ok)
    }
}
