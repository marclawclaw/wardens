//! A deal's checks one at a time, each from only the data it is about, for a program that cannot afford a whole deal.
//! Together they are what [`crate::dkg::qualify`] checks.
use alloc::vec::Vec;

use curve25519_dalek::edwards::EdwardsPoint;
use rand_core::{CryptoRng, RngCore};

use crate::channel::Channel;
use crate::group::{evaluate, lagrange};
use crate::{EncryptionSecret, Ephemeral, Opening, Point, Round, Schnorr, Scope, Seat, SecretId, WireScalar};

/// Whether the dealer proved that it made the key it encrypted with.
pub fn ephemeral_holds(scope: &Scope, dealer: Seat, ephemeral: &Ephemeral) -> bool {
    ephemeral.verify(&scope.batch_context(dealer))
}

/// Whether the dealer proved that it knows its constant term for `secret`.
pub fn constant_holds(scope: &Scope, dealer: Seat, secret: &SecretId, constant: &Point, proof: &Schnorr) -> bool {
    !constant.is_identity() && proof.verify(&scope.context(dealer, secret), constant)
}

/// Whether a reshare's dealer used the constant term it must: `λ_i·Y_i`, for its public share `Y_i` of the secret and the
/// seats that deal.
pub fn moved_holds(dealers: &[Seat], dealer: Seat, share: &Point, constant: &Point) -> bool {
    let Some(position) = dealers.iter().position(|seat| *seat == dealer) else { return false };
    lagrange(dealers, None).is_ok_and(|all| Point::new(share.element() * all[position]) == *constant)
}

/// The point `f(seat)·G` of the polynomial with these commitments.
pub fn evaluate_at(commitments: &[Point], seat: Seat) -> Point {
    let commitments: Vec<_> = commitments.iter().map(|point| *point.element()).collect();
    Point::new(evaluate(&commitments, seat))
}

pub fn sum<'a>(points: impl Iterator<Item = &'a Point>) -> Point {
    Point::new(points.map(Point::element).sum::<EdwardsPoint>())
}

/// Whether the share a dealer encrypted to `seat`, whose share key is `receiver`, is the one behind `expected`. `None`
/// if the opening is not proven.
#[allow(clippy::too_many_arguments)]
pub fn share_matches(
    scope: &Scope,
    dealer: Seat,
    key: Point,
    seat: Seat,
    receiver: Point,
    secret: &SecretId,
    share: &WireScalar,
    expected: &Point,
    opening: &Opening,
) -> Option<bool> {
    Channel { context: scope.batch_context(dealer), key, receiver, seat }.matches(opening, secret, share, expected)
}

/// `seat`'s evidence about what a dealer encrypted to it, whether right or wrong. Posting it makes public everything that
/// dealer sent the seat in this run. `None` if `private` is not the seat's key.
pub fn open<R: RngCore + CryptoRng>(
    round: &Round,
    dealer: Seat,
    key: Point,
    seat: Seat,
    private: &EncryptionSecret,
    rng: &mut R,
) -> Option<Opening> {
    let receiver = round.recipients.key(seat).ok().filter(|receiver| *receiver == private.public())?;
    let context = round.scope.batch_context(dealer);
    Some(Channel { context, key, receiver, seat }.open(private, rng))
}
