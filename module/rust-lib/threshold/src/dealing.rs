//! One round of verifiable secret sharing over a batch of secrets. The DKG, refresh and reshare differ only in the
//! constant term each dealer must use.
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::traits::Identity;
use curve25519_dalek::Scalar;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::channel::{Channel, EncryptionSecret, Ephemeral, Opening, Operation, Scope, Sender};
use crate::group::evaluate;
use crate::hash::Hash;
use crate::proof::Schnorr;
use crate::{Error, Fault, Params, Point, Seat, SecretId, Verdict, WireScalar};

/// The cohort that receives shares: its size and threshold, and each seat's share key.
#[derive(Clone, Debug)]
pub struct Recipients {
    params: Params,
    keys: Vec<Point>,
}

impl Recipients {
    /// `keys` in seat order, no two alike: a warden with two seats' key would hold two shares.
    pub fn new(params: Params, keys: Vec<Point>) -> Result<Self, Error> {
        if keys.len() != params.n() {
            return Err(Error::InvalidParams);
        }
        let distinct: BTreeSet<_> = keys.iter().map(Point::as_bytes).collect();
        if distinct.len() != keys.len() || keys.iter().any(Point::is_identity) {
            return Err(Error::InvalidKey);
        }
        Ok(Self { params, keys })
    }

    pub fn params(&self) -> &Params {
        &self.params
    }

    pub(crate) fn key(&self, seat: Seat) -> Result<Point, Error> {
        self.params.check_seat(seat)?;
        Ok(self.keys[usize::from(seat) - 1])
    }
}

/// What every participant in a run agrees on beforehand.
#[derive(Clone, Debug)]
pub struct Round {
    pub(crate) scope: Scope,
    pub(crate) secrets: Vec<SecretId>,
    pub(crate) recipients: Recipients,
}

pub(crate) fn check_secrets(secrets: &[SecretId]) -> Result<(), Error> {
    // A repeated id would repeat a mask, and two ciphertexts under one mask reveal their difference.
    let distinct: BTreeSet<_> = secrets.iter().collect();
    (!secrets.is_empty() && distinct.len() == secrets.len()).then_some(()).ok_or(Error::InvalidBatch)
}

/// A dealer's message: for each secret, a polynomial's commitments and its value for each seat, encrypted.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Deal {
    pub dealer: Seat,
    pub ephemeral: Ephemeral,
    pub secrets: Vec<DealtSecret>,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct DealtSecret {
    /// `C_k`, the commitments to the polynomial's coefficients, constant term first.
    pub commitments: Vec<Point>,
    /// In a DKG, proof of knowledge of the constant term.
    pub proof: Option<Schnorr>,
    /// Each seat's share, encrypted, in seat order.
    pub shares: Vec<WireScalar>,
}

/// A seat's evidence that another sent it a scalar that does not match its public counterpart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Complaint {
    pub accused: Seat,
    /// Who complains: the seat the share was sent to.
    pub seat: Seat,
    /// The secret's position in the batch.
    pub item: u32,
    pub opening: Opening,
}

/// The constant term a dealer must use for each secret.
pub(crate) enum Constants {
    /// Its own choice, which it proves it knows.
    Fresh,
    Zero,
    Fixed(Vec<Point>),
}

/// The deals that count, and who is at fault in the run.
#[derive(Clone, Debug)]
pub struct Qualified {
    /// The round the deals were checked for.
    round: [u8; 32],
    pub(crate) deals: Vec<Deal>,
    /// Dealers left out, and why.
    pub faults: Vec<(Seat, Fault)>,
    /// Seats that complained about a correct share.
    pub unfounded: Vec<Seat>,
}

impl Qualified {
    /// The dealers that count, in seat order: `QUAL`.
    pub fn dealers(&self) -> Vec<Seat> {
        self.deals.iter().map(|deal| deal.dealer).collect()
    }

    /// Their deals, in the same order.
    pub fn deals(&self) -> &[Deal] {
        &self.deals
    }

    pub(crate) fn require(self, needed: usize) -> Result<Self, Error> {
        if self.deals.len() < needed {
            return Err(Error::NotEnough { needed, have: self.deals.len(), faults: self.faults });
        }
        Ok(self)
    }

    /// The commitments to the sum of the qualified polynomials, for each secret. Refuses another round's deals, which
    /// were checked against other rules.
    pub(crate) fn sums(&self, round: &Round) -> Result<Vec<Vec<EdwardsPoint>>, Error> {
        self.belongs_to(round)?;
        let mut sums =
            alloc::vec![alloc::vec![EdwardsPoint::identity(); round.recipients.params.t()]; round.secrets.len()];
        for deal in &self.deals {
            for (sum, dealt) in sums.iter_mut().zip(&deal.secrets) {
                sum.iter_mut().zip(&dealt.commitments).for_each(|(total, commitment)| *total += commitment.element());
            }
        }
        Ok(sums)
    }

    fn belongs_to(&self, round: &Round) -> Result<(), Error> {
        (self.round == round.digest()).then_some(()).ok_or(Error::InvalidBatch)
    }
}

impl Round {
    pub fn new(scope: Scope, secrets: Vec<SecretId>, recipients: Recipients) -> Result<Self, Error> {
        check_secrets(&secrets)?;
        Ok(Self { scope, secrets, recipients })
    }

    pub fn secrets(&self) -> &[SecretId] {
        &self.secrets
    }

    pub fn recipients(&self) -> &Recipients {
        &self.recipients
    }

    fn digest(&self) -> [u8; 32] {
        let params = &self.recipients.params;
        let hash = self.scope.hash("round").number(params.n() as u64).number(params.t() as u64);
        let hash = self.recipients.keys.iter().fold(hash, Hash::point);
        self.secrets.iter().fold(hash, |hash, secret| hash.bytes(secret)).digest()
    }

    pub(crate) fn expect(&self, operation: Operation) -> Result<(), Error> {
        (self.scope.operation == operation).then_some(()).ok_or(Error::WrongOperation)
    }

    /// `seat`'s complaints about the deals that pass every public check. Sending them, or an acknowledgement if there
    /// are none, is the verify round.
    pub fn complaints<R: RngCore + CryptoRng>(
        &self,
        qualified: &Qualified,
        seat: Seat,
        key: &EncryptionSecret,
        rng: &mut R,
    ) -> Result<Vec<Complaint>, Error> {
        qualified.belongs_to(self)?;
        let mut complaints = Vec::new();
        for deal in &qualified.deals {
            complaints.extend(self.receive(deal, seat, key, rng)?.err());
        }
        Ok(complaints)
    }

    fn channel(&self, dealer: Seat, key: Point, seat: Seat) -> Result<Channel, Error> {
        Ok(Channel { context: self.scope.batch_context(dealer), key, receiver: self.recipients.key(seat)?, seat })
    }

    pub(crate) fn deal<R: RngCore + CryptoRng>(
        &self,
        dealer: Seat,
        constants: &[Zeroizing<Scalar>],
        prove: bool,
        rng: &mut R,
    ) -> Result<Deal, Error> {
        if constants.len() != self.secrets.len() {
            return Err(Error::InvalidBatch);
        }
        let params = self.recipients.params;
        let sender = Sender::new(&self.scope.batch_context(dealer), rng);
        let channels = params
            .seats()
            .map(|seat| {
                let channel = self.channel(dealer, sender.ephemeral.key, seat)?;
                let shared = sender.shared(&channel.receiver);
                Ok((channel, shared))
            })
            .collect::<Result<Vec<_>, Error>>()?;

        let secrets = self
            .secrets
            .iter()
            .zip(constants)
            .map(|(secret, constant)| {
                let mut coefficients = Zeroizing::new(Vec::with_capacity(params.t()));
                coefficients.push(**constant);
                coefficients.extend((1..params.t()).map(|_| Scalar::random(rng)));
                let commitments: Vec<_> = coefficients.iter().map(Point::base).collect();
                let proof =
                    prove.then(|| Schnorr::prove(&self.scope.context(dealer, secret), constant, &commitments[0], rng));
                let shares = channels
                    .iter()
                    .map(|(channel, shared)| {
                        let x = Scalar::from(channel.seat);
                        let zero = Zeroizing::new(Scalar::ZERO);
                        let share = coefficients.iter().rev().fold(zero, |sum, c| Zeroizing::new(*sum * x + c));
                        channel.seal(secret, shared, &share)
                    })
                    .collect();
                DealtSecret { commitments, proof, shares }
            })
            .collect();
        Ok(Deal { dealer, ephemeral: sender.ephemeral, secrets })
    }

    /// Everything about a deal that anyone can check without a key.
    pub(crate) fn check(&self, deal: &Deal, constants: &Constants) -> Result<(), Fault> {
        let params = self.recipients.params;
        let shaped = deal.secrets.len() == self.secrets.len()
            && deal.secrets.iter().all(|dealt| {
                dealt.commitments.len() == params.t()
                    && dealt.shares.len() == params.n()
                    && dealt.proof.is_some() == matches!(constants, Constants::Fresh)
            });
        if !shaped {
            return Err(Fault::Malformed);
        }
        if !deal.ephemeral.verify(&self.scope.batch_context(deal.dealer)) {
            return Err(Fault::EphemeralProof);
        }
        for (item, (secret, dealt)) in self.secrets.iter().zip(&deal.secrets).enumerate() {
            let constant = &dealt.commitments[0];
            match constants {
                Constants::Fresh => {
                    let context = self.scope.context(deal.dealer, secret);
                    if constant.is_identity() || !dealt.proof.is_some_and(|proof| proof.verify(&context, constant)) {
                        return Err(Fault::ConstantProof);
                    }
                }
                Constants::Zero if !constant.is_identity() => return Err(Fault::WrongConstant),
                Constants::Fixed(expected) if expected.get(item) != Some(constant) => return Err(Fault::WrongConstant),
                Constants::Zero | Constants::Fixed(_) => {}
            }
        }
        Ok(())
    }

    fn expected_share(deal: &Deal, item: usize, seat: Seat) -> Point {
        let commitments: Vec<_> = deal.secrets[item].commitments.iter().map(|point| *point.element()).collect();
        Point::new(evaluate(&commitments, seat))
    }

    /// Decrypts and checks `seat`'s shares from a deal that passed [`Self::check`]: one per secret, or the evidence
    /// against the dealer.
    pub(crate) fn receive<R: RngCore + CryptoRng>(
        &self,
        deal: &Deal,
        seat: Seat,
        key: &EncryptionSecret,
        rng: &mut R,
    ) -> Result<Result<Vec<Zeroizing<Scalar>>, Complaint>, Error> {
        let channel = self.channel(deal.dealer, deal.ephemeral.key, seat)?;
        if key.public() != channel.receiver {
            return Err(Error::InvalidKey);
        }
        let shared = channel.receive(key);
        let mut shares = Vec::with_capacity(self.secrets.len());
        for (item, (secret, dealt)) in self.secrets.iter().zip(&deal.secrets).enumerate() {
            let share = channel.unseal(secret, &shared, &dealt.shares[usize::from(seat) - 1]);
            if Point::base(&share) != Self::expected_share(deal, item, seat) {
                let opening = channel.open(key, rng);
                return Ok(Err(Complaint { accused: deal.dealer, seat, item: item as u32, opening }));
            }
            shares.push(share);
        }
        Ok(Ok(shares))
    }

    /// Decides a complaint about a deal that passed [`Self::check`].
    pub(crate) fn judge(&self, deal: &Deal, complaint: &Complaint) -> Result<Verdict, Error> {
        let item = complaint.item as usize;
        let secret = self.secrets.get(item).ok_or(Error::InvalidComplaint)?;
        if complaint.accused != deal.dealer {
            return Err(Error::InvalidComplaint);
        }
        let channel =
            self.channel(deal.dealer, deal.ephemeral.key, complaint.seat).map_err(|_| Error::InvalidComplaint)?;
        let sealed = &deal.secrets[item].shares[usize::from(complaint.seat) - 1];
        let expected = Self::expected_share(deal, item, complaint.seat);
        match channel.matches(&complaint.opening, secret, sealed, &expected) {
            None => Err(Error::InvalidComplaint),
            Some(true) => Ok(Verdict::Unfounded),
            Some(false) => Ok(Verdict::Upheld(Fault::BadShare { seat: complaint.seat, item: complaint.item })),
        }
    }

    /// Splits a run's deals into those that count and those at fault. Everyone with the same deals and complaints gets
    /// the same answer, whatever their order. Complaints that prove nothing are ignored, and so are deals from seats that
    /// may not deal, for which `constants` gives `None`.
    pub(crate) fn qualify(
        &self,
        deals: &[Deal],
        complaints: &[Complaint],
        constants: impl Fn(Seat) -> Option<Constants>,
    ) -> Qualified {
        let mut qualified =
            Qualified { round: self.digest(), deals: Vec::new(), faults: Vec::new(), unfounded: Vec::new() };
        let dealers: BTreeSet<_> = deals.iter().map(|deal| deal.dealer).collect();
        for dealer in dealers {
            let Some(constants) = constants(dealer) else { continue };
            let mut own = deals.iter().filter(|deal| deal.dealer == dealer);
            let Some(deal) = own.next() else { continue };
            let mut fault = if own.any(|other| other != deal) {
                Some(Fault::Equivocated)
            } else {
                self.check(deal, &constants).err()
            };
            if fault.is_none() {
                let mut upheld = BTreeSet::new();
                for complaint in complaints.iter().filter(|complaint| complaint.accused == dealer) {
                    match self.judge(deal, complaint) {
                        Ok(Verdict::Upheld(_)) => {
                            upheld.insert((complaint.seat, complaint.item));
                        }
                        Ok(Verdict::Unfounded) => qualified.unfounded.push(complaint.seat),
                        Err(_) => {}
                    }
                }
                fault = upheld.first().map(|&(seat, item)| Fault::BadShare { seat, item });
            }
            match fault {
                Some(fault) => qualified.faults.push((dealer, fault)),
                None => qualified.deals.push(deal.clone()),
            }
        }
        qualified.unfounded.sort_unstable();
        qualified.unfounded.dedup();
        qualified
    }

    /// `seat`'s sum over the qualified deals, one per secret. A complaint here is a dealer's fault that came to light
    /// late: qualify again with it.
    pub(crate) fn collect<R: RngCore + CryptoRng>(
        &self,
        qualified: &Qualified,
        seat: Seat,
        key: &EncryptionSecret,
        rng: &mut R,
    ) -> Result<Result<Vec<Zeroizing<Scalar>>, Complaint>, Error> {
        qualified.belongs_to(self)?;
        let mut sums = alloc::vec![Zeroizing::new(Scalar::ZERO); self.secrets.len()];
        for deal in &qualified.deals {
            match self.receive(deal, seat, key, rng)? {
                Err(complaint) => return Ok(Err(complaint)),
                Ok(shares) => sums.iter_mut().zip(&shares).for_each(|(sum, share)| **sum += **share),
            }
        }
        Ok(Ok(sums))
    }
}
