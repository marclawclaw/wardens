//! Release: seats give their shares of a secret to one recipient, who alone can open them.
//!
//! A handover is the same message with another receiver: the leaving warden gives its share to the incoming one.
//!
//! Nobody but the recipient can tell whether a contribution holds the right share, so a wrong one is disputed: the
//! recipient reveals the Diffie-Hellman point, and anyone decrypts it. That makes public the scalar in the contribution it
//! complains about, and in no other ([`crate::Ephemeral`]).
//!
//! Nothing stops a recipient from complaining about a correct contribution. [`Release::judge`] calls that
//! [`Verdict::Unfounded`], but by then the share is public. After a release that share no longer matters. After a
//! handover it does, and the cohort must refresh at once; the exposure is the incoming warden's doing.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::Scalar;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::channel::{Channel, Sender};
use crate::group::{self, key_package, lagrange, public_key, public_share, seat_of};
use crate::{
    EncryptionSecret, Ephemeral, Error, Fault, KeyPackage, Opening, Operation, Point, PublicKeyPackage, Scope, Seat,
    SecretId, Verdict, WireScalar,
};

/// A release of one secret, or the handover of one seat's share of it.
#[derive(Clone, Debug)]
pub struct Release<'a> {
    scope: Scope,
    secret: SecretId,
    public: &'a PublicKeyPackage,
    recipient: Point,
}

/// A seat's share, encrypted to the recipient.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Contribution {
    pub seat: Seat,
    pub ephemeral: Ephemeral,
    pub share: WireScalar,
}

/// What a recipient finds in a bundle.
pub struct Opened {
    /// The secret, checked against `P`, once `t` contributions are good.
    pub secret: Option<Zeroizing<Scalar>>,
    /// Seats whose contribution fails a check anyone can make.
    pub faults: Vec<(Seat, Fault)>,
    /// The evidence against each seat that sent a wrong share. Posting it is the recipient's choice.
    pub complaints: Vec<(Seat, Opening)>,
}

/// Whether a contribution is bound to this release. [`Release::check`], for who does not have the secret's public data.
pub fn proven(scope: &Scope, secret: &SecretId, contribution: &Contribution) -> bool {
    contribution.ephemeral.verify(&scope.context(contribution.seat, secret))
}

/// [`Release::judge`], for who has no more of the secret's public data than `expected`, the `Y_i` of the contribution's
/// seat.
pub fn judge_share(
    scope: &Scope,
    secret: &SecretId,
    recipient: &Point,
    contribution: &Contribution,
    expected: &Point,
    opening: &Opening,
) -> Result<Verdict, Error> {
    if !proven(scope, secret, contribution) {
        return Err(Error::InvalidComplaint);
    }
    let seat = contribution.seat;
    let context = scope.context(seat, secret);
    let channel = Channel { context, key: contribution.ephemeral.key, receiver: *recipient, seat };
    match channel.matches(opening, secret, &contribution.share, expected) {
        None => Err(Error::InvalidComplaint),
        Some(true) => Ok(Verdict::Unfounded),
        Some(false) => Ok(Verdict::Upheld(Fault::BadShare { seat, item: 0 })),
    }
}

/// Opens a released secret from its first `needed` contributions, for who knows no more of it than its `P`. `None` if one of
/// them is wrong: it takes every `Y_i` to tell which.
pub fn open_right_shares(
    scope: &Scope,
    secret: &SecretId,
    public: &Point,
    needed: usize,
    contributions: &[Contribution],
    key: &EncryptionSecret,
) -> Result<Option<Zeroizing<Scalar>>, Error> {
    if scope.operation != Operation::Release {
        return Err(Error::WrongOperation);
    }
    let sound: Vec<_> = contributions.iter().filter(|share| proven(scope, secret, share)).take(needed).collect();
    if needed == 0 || sound.len() < needed {
        return Err(Error::NotEnough { needed, have: sound.len(), faults: Vec::new() });
    }
    let seats: Vec<_> = sound.iter().map(|share| share.seat).collect();
    let mut opened = Zeroizing::new(Scalar::ZERO);
    for (contribution, coefficient) in sound.iter().zip(lagrange(&seats, None)?) {
        let context = scope.context(contribution.seat, secret);
        let (key_sent, seat) = (contribution.ephemeral.key, contribution.seat);
        let channel = Channel { context, key: key_sent, receiver: key.public(), seat };
        *opened += coefficient * *channel.unseal(secret, &channel.receive(key), &contribution.share);
    }
    Ok((Point::base(&opened) == *public).then_some(opened))
}

impl<'a> Release<'a> {
    pub fn new(scope: Scope, secret: SecretId, public: &'a PublicKeyPackage, recipient: Point) -> Result<Self, Error> {
        if !matches!(scope.operation, Operation::Release | Operation::Handover) {
            return Err(Error::WrongOperation);
        }
        if recipient.is_identity() {
            return Err(Error::InvalidKey);
        }
        group::params(public)?;
        Ok(Self { scope, secret, public, recipient })
    }

    fn channel(&self, seat: Seat, key: Point) -> Channel {
        Channel { context: self.scope.context(seat, &self.secret), key, receiver: self.recipient, seat }
    }

    pub fn contribute<R: RngCore + CryptoRng>(&self, key: &KeyPackage, rng: &mut R) -> Result<Contribution, Error> {
        let seat = seat_of(self.public, key)?;
        let sender = Sender::new(&self.scope.context(seat, &self.secret), rng);
        let channel = self.channel(seat, sender.ephemeral.key);
        let share = Zeroizing::new(key.signing_share().to_scalar());
        let share = channel.seal(&self.secret, &sender.shared(&self.recipient), &share);
        Ok(Contribution { seat, ephemeral: sender.ephemeral, share })
    }

    /// What anyone can check. A contribution that fails must be refused, never complained about.
    pub fn check(&self, contribution: &Contribution) -> Result<(), Fault> {
        if public_share(self.public, contribution.seat).is_err() {
            return Err(Fault::Malformed);
        }
        proven(&self.scope, &self.secret, contribution).then_some(()).ok_or(Fault::EphemeralProof)
    }

    /// The share in a contribution, or the evidence that it is wrong. Refuses a contribution that fails
    /// [`Self::check`] with [`Error::Blamed`].
    pub fn open<R: RngCore + CryptoRng>(
        &self,
        contribution: &Contribution,
        key: &EncryptionSecret,
        rng: &mut R,
    ) -> Result<Result<KeyPackage, Opening>, Error> {
        if key.public() != self.recipient {
            return Err(Error::InvalidKey);
        }
        self.check(contribution).map_err(|fault| Error::Blamed(alloc::vec![(contribution.seat, fault)]))?;
        let channel = self.channel(contribution.seat, contribution.ephemeral.key);
        let share = channel.unseal(&self.secret, &channel.receive(key), &contribution.share);
        match key_package(self.public, contribution.seat, &share) {
            Ok(package) => Ok(Ok(package)),
            Err(Error::Inconsistent) => Ok(Err(channel.open(key, rng))),
            Err(error) => Err(error),
        }
    }

    /// Decides a recipient's complaint about a contribution that passed [`Self::check`].
    pub fn judge(&self, contribution: &Contribution, opening: &Opening) -> Result<Verdict, Error> {
        let expected = public_share(self.public, contribution.seat)?;
        judge_share(&self.scope, &self.secret, &self.recipient, contribution, &expected, opening)
    }

    /// Opens a released secret from its contributions.
    pub fn open_bundle<R: RngCore + CryptoRng>(
        &self,
        contributions: &[Contribution],
        key: &EncryptionSecret,
        rng: &mut R,
    ) -> Result<Opened, Error> {
        if self.scope.operation != Operation::Release {
            return Err(Error::WrongOperation);
        }
        let needed = group::params(self.public)?.t();
        let mut opened = Opened { secret: None, faults: Vec::new(), complaints: Vec::new() };
        // Sized beforehand: growing would leave copies of shares in freed memory.
        let mut seats = Vec::with_capacity(contributions.len());
        let mut shares = Vec::with_capacity(contributions.len());
        for contribution in contributions {
            if seats.contains(&contribution.seat) {
                continue;
            }
            match self.open(contribution, key, rng) {
                Ok(Ok(package)) => {
                    seats.push(contribution.seat);
                    shares.push(package);
                }
                Ok(Err(opening)) => opened.complaints.push((contribution.seat, opening)),
                Err(Error::Blamed(faults)) => opened.faults.extend(faults),
                Err(error) => return Err(error),
            }
        }
        if seats.len() < needed {
            return Ok(opened);
        }
        let coefficients = lagrange(&seats[..needed], None)?;
        let mut secret = Zeroizing::new(Scalar::ZERO);
        for (coefficient, package) in coefficients.iter().zip(&shares) {
            *secret += coefficient * package.signing_share().to_scalar();
        }
        if Point::base(&secret) != public_key(self.public) {
            return Err(Error::Inconsistent);
        }
        opened.secret = Some(secret);
        Ok(opened)
    }
}
