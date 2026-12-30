//! Derivation: `s·H` for a point `H`, computed without putting `s` together.
//!
//! Each seat publishes `s_i·H` with a proof that it used the `s_i` behind `Y_i`. `s·H` says nothing about `s` to
//! anyone who cannot compute discrete logarithms. Which `H` may be asked for is the policy's decision.
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::traits::Identity;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::group::{self, lagrange, public_share, seat_of};
use crate::{Dleq, Error, Fault, KeyPackage, Operation, Point, PublicKeyPackage, Scope, Seat, SecretId};

#[derive(Clone, Debug)]
pub struct Derivation<'a> {
    scope: Scope,
    secret: SecretId,
    public: &'a PublicKeyPackage,
    base: Point,
}

/// A seat's `s_i·H`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Part {
    pub seat: Seat,
    pub value: Point,
    pub proof: Dleq,
}

/// Whether a part is `s_i·base`, where `public` is the `Y_i` of its seat. [`Derivation::check`], for who has no more of the
/// secret's public data.
pub fn holds(scope: &Scope, secret: &SecretId, public: &Point, base: &Point, part: &Part) -> bool {
    part.proof.verify(&scope.context(part.seat, secret), public, base, &part.value)
}

/// `s·H` from parts that were checked before: those of the seats that count for an event, for one. It takes `t` of them,
/// which this cannot tell.
pub fn join(parts: &[Part]) -> Result<Point, Error> {
    let seats: Vec<_> = parts.iter().map(|part| part.seat).collect();
    let mut sum = EdwardsPoint::identity();
    for (part, coefficient) in parts.iter().zip(lagrange(&seats, None)?) {
        sum += part.value.element() * coefficient;
    }
    Ok(Point::new(sum))
}

impl<'a> Derivation<'a> {
    /// `base` is `H`.
    pub fn new(scope: Scope, secret: SecretId, public: &'a PublicKeyPackage, base: Point) -> Result<Self, Error> {
        if scope.operation != Operation::Derive {
            return Err(Error::WrongOperation);
        }
        if base.is_identity() {
            return Err(Error::InvalidKey);
        }
        group::params(public)?;
        Ok(Self { scope, secret, public, base })
    }

    pub fn part<R: RngCore + CryptoRng>(&self, key: &KeyPackage, rng: &mut R) -> Result<Part, Error> {
        let seat = seat_of(self.public, key)?;
        let share = Zeroizing::new(key.signing_share().to_scalar());
        let value = Point::new(self.base.element() * *share);
        let public = public_share(self.public, seat)?;
        let context = self.scope.context(seat, &self.secret);
        let proof = Dleq::prove(&context, &share, &public, &self.base, &value, rng);
        Ok(Part { seat, value, proof })
    }

    pub fn check(&self, part: &Part) -> Result<(), Fault> {
        let public = public_share(self.public, part.seat).map_err(|_| Fault::Malformed)?;
        holds(&self.scope, &self.secret, &public, &self.base, part).then_some(()).ok_or(Fault::ValueProof)
    }

    /// `s·H` from any `t` good parts, and the seats whose parts are bad.
    pub fn combine(&self, parts: &[Part]) -> Result<(Point, Vec<(Seat, Fault)>), Error> {
        let needed = group::params(self.public)?.t();
        let mut good = BTreeMap::new();
        let mut faults = Vec::new();
        for part in parts {
            match self.check(part) {
                Ok(()) => {
                    good.insert(part.seat, *part);
                }
                Err(fault) => faults.push((part.seat, fault)),
            }
        }
        if good.len() < needed {
            return Err(Error::NotEnough { needed, have: good.len(), faults });
        }
        let good: Vec<_> = good.into_values().take(needed).collect();
        Ok((join(&good)?, faults))
    }
}
