//! Repair: `t` helpers rebuild a lost seat's shares for a new warden (Stinson and Wei, ePrint 2017/1155), without the
//! lost warden, and without any helper showing its own.
//!
//! The split is `frost-core`'s [`repairable`](frost_core::keys::repairable); the other steps are sums. This module adds what makes a wrong
//! part its sender's fault: helper `j` also publishes `Δ_jk = δ_jk·G`. Anyone checks `Σ_k Δ_jk = λ_j(r)·Y_j`, each
//! helper checks its `δ_jk` against `Δ_jk`, and the incoming warden checks `σ_k·G = Σ_j Δ_jk`.
//!
//! 1. Each helper sends a [`Split`]: its weighted share in `t` random parts, one for each helper.
//! 2. Each helper adds up the parts it received and sends the incoming warden the [`Sum`].
//! 3. The incoming warden adds up the sums and has the lost seat's shares.
//!
//! If anyone is at fault the run stops, and starts again with another set of helpers and fresh randomness. Take each step
//! once the last one's deadline is past: a helper that has not spoken yet counts as missing.
//!
//! The repaired share is the one the lost warden had. A [`crate::refresh`] must follow.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::traits::Identity;
use curve25519_dalek::Scalar;
use frost_core::keys::repairable::repair_share_part1;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::channel::{Channel, Sender};
use crate::dealing::check_secrets;
use crate::group::{self, identifier, key_package, lagrange, public_share, seat_of};
use crate::{
    Complaint, EncryptionSecret, Ephemeral, Error, Fault, KeyPackage, Operation, Point, PublicKeyPackage, Recipients,
    Scope, Seat, SecretId, Verdict, WireScalar,
};

/// What every participant in a repair agrees on beforehand.
pub struct Repair<'a> {
    cohort: [u8; 32],
    run: u64,
    secrets: Vec<SecretId>,
    publics: &'a [PublicKeyPackage],
    cohort_keys: &'a Recipients,
    lost: Seat,
    helpers: Vec<Seat>,
    incoming: Point,
}

/// A helper's message to the other helpers.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Split {
    pub helper: Seat,
    pub ephemeral: Ephemeral,
    /// One per secret.
    pub secrets: Vec<SplitShare>,
}

/// One weighted share in parts, in the helpers' order.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SplitShare {
    /// `Δ_jk`.
    pub publics: Vec<Point>,
    /// `δ_jk`, each encrypted to its helper.
    pub parts: Vec<WireScalar>,
}

/// A helper's message to the incoming warden.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Sum {
    pub helper: Seat,
    pub ephemeral: Ephemeral,
    /// `σ_k` for each secret, encrypted to the incoming warden.
    pub sums: Vec<WireScalar>,
}

impl<'a> Repair<'a> {
    /// `cohort_keys` are the cohort's share keys, `helpers` exactly `t` seats other than `lost`, and `incoming` the
    /// new warden's share key. `publics` is in the order of `secrets`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cohort: [u8; 32],
        run: u64,
        secrets: Vec<SecretId>,
        publics: &'a [PublicKeyPackage],
        cohort_keys: &'a Recipients,
        lost: Seat,
        mut helpers: Vec<Seat>,
        incoming: Point,
    ) -> Result<Self, Error> {
        check_secrets(&secrets)?;
        if publics.len() != secrets.len() {
            return Err(Error::InvalidBatch);
        }
        let params = cohort_keys.params();
        for public in publics {
            if group::params(public)? != *params {
                return Err(Error::InvalidParams);
            }
        }
        params.check_seat(lost)?;
        helpers.sort_unstable();
        // `lagrange` refuses repeated seats.
        lagrange(&helpers, Some(lost))?;
        for &helper in &helpers {
            params.check_seat(helper)?;
        }
        if helpers.len() != params.t() || helpers.contains(&lost) {
            return Err(Error::InvalidSeat);
        }
        // A warden of this cohort has a share already, and must not get a second.
        let seated = params.seats().any(|seat| cohort_keys.key(seat).is_ok_and(|key| key == incoming));
        if incoming.is_identity() || seated {
            return Err(Error::InvalidKey);
        }
        Ok(Self { cohort, run, secrets, publics, cohort_keys, lost, helpers, incoming })
    }

    fn context(&self, operation: Operation, sender: Seat) -> [u8; 32] {
        Scope { operation, cohort: self.cohort, run: self.run }.batch_context(sender)
    }

    fn split_channel(&self, from: Seat, key: Point, to: Seat) -> Result<Channel, Error> {
        let context = self.context(Operation::RepairSplit, from);
        Ok(Channel { context, key, receiver: self.cohort_keys.key(to)?, seat: to })
    }

    fn sum_channel(&self, from: Seat, key: Point) -> Channel {
        let context = self.context(Operation::RepairSum, from);
        Channel { context, key, receiver: self.incoming, seat: self.lost }
    }

    fn position(&self, helper: Seat) -> Result<usize, Error> {
        self.helpers.binary_search(&helper).map_err(|_| Error::InvalidSeat)
    }

    /// Step 1, from the helper's share of each secret.
    pub fn split<R: RngCore + CryptoRng>(&self, keys: &[KeyPackage], rng: &mut R) -> Result<Split, Error> {
        if keys.len() != self.publics.len() {
            return Err(Error::InvalidBatch);
        }
        let helper = seat_of(&self.publics[0], &keys[0])?;
        self.position(helper)?;
        let ids = self.helpers.iter().map(|&seat| identifier(seat)).collect::<Result<Vec<_>, _>>()?;
        let lost = identifier(self.lost)?;
        let sender = Sender::new(&self.context(Operation::RepairSplit, helper), rng);
        let channels = self
            .helpers
            .iter()
            .map(|&to| {
                let channel = self.split_channel(helper, sender.ephemeral.key, to)?;
                let shared = sender.shared(&channel.receiver);
                Ok((channel, shared))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let secrets = self
            .secrets
            .iter()
            .zip(self.publics)
            .zip(keys)
            .map(|((secret, public), key)| {
                if seat_of(public, key)? != helper {
                    return Err(Error::InvalidSeat);
                }
                let deltas = repair_share_part1(&ids, key, rng, lost).map_err(|_| Error::InvalidSeat)?;
                let mut split = SplitShare { publics: Vec::new(), parts: Vec::new() };
                for (id, (channel, shared)) in ids.iter().zip(&channels) {
                    let delta = Zeroizing::new(deltas.get(id).ok_or(Error::InvalidSeat)?.to_scalar());
                    split.publics.push(Point::base(&delta));
                    split.parts.push(channel.seal(secret, shared, &delta));
                }
                Ok(split)
            })
            .collect::<Result<_, Error>>()?;
        Ok(Split { helper, ephemeral: sender.ephemeral, secrets })
    }

    /// What anyone can check about a split: that its parts add up to the helper's weighted share.
    pub fn check_split(&self, split: &Split) -> Result<(), Fault> {
        let position = self.position(split.helper).map_err(|_| Fault::Malformed)?;
        let t = self.helpers.len();
        let shaped = split.secrets.len() == self.secrets.len()
            && split.secrets.iter().all(|share| share.publics.len() == t && share.parts.len() == t);
        if !shaped {
            return Err(Fault::Malformed);
        }
        if !split.ephemeral.verify(&self.context(Operation::RepairSplit, split.helper)) {
            return Err(Fault::EphemeralProof);
        }
        let coefficient = lagrange(&self.helpers, Some(self.lost)).map_err(|_| Fault::Malformed)?[position];
        for (share, public) in split.secrets.iter().zip(self.publics) {
            let sum = share.publics.iter().fold(EdwardsPoint::identity(), |sum, point| sum + point.element());
            let weighted = public_share(public, split.helper).map_err(|_| Fault::Malformed)?.element() * coefficient;
            if sum != weighted {
                return Err(Fault::WrongParts);
            }
        }
        Ok(())
    }

    /// The splits in the helpers' order, or everyone at fault.
    fn splits<'s>(&self, splits: &'s [Split]) -> Result<Vec<&'s Split>, Error> {
        let mut ordered = Vec::new();
        let mut faults = Vec::new();
        for &helper in &self.helpers {
            let mut own = splits.iter().filter(|split| split.helper == helper);
            match own.next() {
                None => faults.push((helper, Fault::Missing)),
                Some(split) if own.any(|other| other != split) => faults.push((helper, Fault::Equivocated)),
                Some(split) => match self.check_split(split) {
                    Ok(()) => ordered.push(split),
                    Err(fault) => faults.push((helper, fault)),
                },
            }
        }
        if !faults.is_empty() {
            return Err(Error::Blamed(faults));
        }
        Ok(ordered)
    }

    /// Step 2: adds up the parts sent to `helper`. The inner error is the evidence against a helper that sent a wrong
    /// one.
    pub fn sum<R: RngCore + CryptoRng>(
        &self,
        helper: Seat,
        key: &EncryptionSecret,
        splits: &[Split],
        rng: &mut R,
    ) -> Result<Result<Sum, Complaint>, Error> {
        let position = self.position(helper)?;
        if key.public() != self.cohort_keys.key(helper)? {
            return Err(Error::InvalidKey);
        }
        let splits = self.splits(splits)?;
        let mut sigmas = alloc::vec![Zeroizing::new(Scalar::ZERO); self.secrets.len()];
        for split in splits {
            let channel = self.split_channel(split.helper, split.ephemeral.key, helper)?;
            let shared = channel.receive(key);
            for (item, (secret, share)) in self.secrets.iter().zip(&split.secrets).enumerate() {
                let delta = channel.unseal(secret, &shared, &share.parts[position]);
                if Point::base(&delta) != share.publics[position] {
                    let opening = channel.open(key, rng);
                    return Ok(Err(Complaint { accused: split.helper, seat: helper, item: item as u32, opening }));
                }
                *sigmas[item] += *delta;
            }
        }
        let sender = Sender::new(&self.context(Operation::RepairSum, helper), rng);
        let channel = self.sum_channel(helper, sender.ephemeral.key);
        let shared = sender.shared(&self.incoming);
        let sums = self.secrets.iter().zip(&sigmas).map(|(secret, sigma)| channel.seal(secret, &shared, sigma));
        Ok(Ok(Sum { helper, ephemeral: sender.ephemeral, sums: sums.collect() }))
    }

    /// Decides a helper's complaint about a split that passed [`Self::check_split`].
    pub fn judge_split(&self, split: &Split, complaint: &Complaint) -> Result<Verdict, Error> {
        self.check_split(split).map_err(|_| Error::InvalidComplaint)?;
        let position = self.position(complaint.seat).map_err(|_| Error::InvalidComplaint)?;
        let item = complaint.item as usize;
        let secret = self.secrets.get(item).ok_or(Error::InvalidComplaint)?;
        if complaint.accused != split.helper {
            return Err(Error::InvalidComplaint);
        }
        let share = &split.secrets[item];
        let channel = self.split_channel(split.helper, split.ephemeral.key, complaint.seat)?;
        verdict(
            channel.matches(&complaint.opening, secret, &share.parts[position], &share.publics[position]),
            complaint,
        )
    }

    /// What anyone can check about a sum.
    pub fn check_sum(&self, sum: &Sum) -> Result<(), Fault> {
        if self.position(sum.helper).is_err() || sum.sums.len() != self.secrets.len() {
            return Err(Fault::Malformed);
        }
        let context = self.context(Operation::RepairSum, sum.helper);
        sum.ephemeral.verify(&context).then_some(()).ok_or(Fault::EphemeralProof)
    }

    /// `Σ_j Δ_jk`, what helper `k`'s sum for one secret must match.
    fn expected_sum(splits: &[&Split], item: usize, position: usize) -> Point {
        let parts = splits.iter().map(|split| split.secrets[item].publics[position].element());
        Point::new(parts.fold(EdwardsPoint::identity(), |sum, part| sum + part))
    }

    /// Step 3: the lost seat's share of each secret, for the incoming warden. The inner error is the evidence against
    /// a helper that sent a wrong sum.
    pub fn recover<R: RngCore + CryptoRng>(
        &self,
        key: &EncryptionSecret,
        splits: &[Split],
        sums: &[Sum],
        rng: &mut R,
    ) -> Result<Result<Vec<KeyPackage>, Complaint>, Error> {
        if key.public() != self.incoming {
            return Err(Error::InvalidKey);
        }
        let splits = self.splits(splits)?;
        let mut faults = Vec::new();
        let mut shares = alloc::vec![Zeroizing::new(Scalar::ZERO); self.secrets.len()];
        for (position, &helper) in self.helpers.iter().enumerate() {
            let mut own = sums.iter().filter(|sum| sum.helper == helper);
            let sum = match own.next() {
                None => {
                    faults.push((helper, Fault::Missing));
                    continue;
                }
                Some(sum) if own.any(|other| other != sum) => {
                    faults.push((helper, Fault::Equivocated));
                    continue;
                }
                Some(sum) => sum,
            };
            if let Err(fault) = self.check_sum(sum) {
                faults.push((helper, fault));
                continue;
            }
            let channel = self.sum_channel(helper, sum.ephemeral.key);
            let shared = channel.receive(key);
            for (item, secret) in self.secrets.iter().enumerate() {
                let sigma = channel.unseal(secret, &shared, &sum.sums[item]);
                if Point::base(&sigma) != Self::expected_sum(&splits, item, position) {
                    let opening = channel.open(key, rng);
                    return Ok(Err(Complaint { accused: helper, seat: self.lost, item: item as u32, opening }));
                }
                *shares[item] += *sigma;
            }
        }
        if !faults.is_empty() {
            return Err(Error::Blamed(faults));
        }
        let packages = self.publics.iter().zip(&shares).map(|(public, share)| key_package(public, self.lost, share));
        packages.collect::<Result<_, _>>().map(Ok)
    }

    /// Decides the incoming warden's complaint about a sum that passed [`Self::check_sum`].
    pub fn judge_sum(&self, splits: &[Split], sum: &Sum, complaint: &Complaint) -> Result<Verdict, Error> {
        self.check_sum(sum).map_err(|_| Error::InvalidComplaint)?;
        let splits = self.splits(splits)?;
        let item = complaint.item as usize;
        let secret = self.secrets.get(item).ok_or(Error::InvalidComplaint)?;
        if complaint.accused != sum.helper || complaint.seat != self.lost {
            return Err(Error::InvalidComplaint);
        }
        let expected = Self::expected_sum(&splits, item, self.position(sum.helper)?);
        let channel = self.sum_channel(sum.helper, sum.ephemeral.key);
        verdict(channel.matches(&complaint.opening, secret, &sum.sums[item], &expected), complaint)
    }
}

fn verdict(matches: Option<bool>, complaint: &Complaint) -> Result<Verdict, Error> {
    match matches {
        None => Err(Error::InvalidComplaint),
        Some(true) => Ok(Verdict::Unfounded),
        Some(false) => Ok(Verdict::Upheld(Fault::BadShare { seat: complaint.seat, item: complaint.item })),
    }
}
