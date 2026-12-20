//! The engine's properties. Random choices come from a fixed seed; set `WARDENS_TEST_SEED` to try others.
mod faults;
mod operations;
mod secrecy;

use std::prelude::v1::*;
use std::vec;

use curve25519_dalek::Scalar;
use rand::seq::SliceRandom;
use rand::SeedableRng;
pub use rand_chacha::ChaCha20Rng;

use crate::group::lagrange;
use crate::{
    dkg, refresh, Complaint, EncryptionSecret, KeyPackage, Operation, Params, Point, PublicKeyPackage, Recipients,
    Round, Scope, Seat, SecretId,
};

pub const COHORT: [u8; 32] = [7; 32];

pub fn rng(test: u64) -> ChaCha20Rng {
    let seed = std::env::var("WARDENS_TEST_SEED").map_or(1, |seed| seed.parse::<u64>().expect("a number"));
    ChaCha20Rng::seed_from_u64(seed << 32 | test)
}

pub fn scope(operation: Operation, run: u64) -> Scope {
    Scope { operation, cohort: COHORT, run }
}

pub fn ids(count: u8) -> Vec<SecretId> {
    (1..=count).map(|id| [id; 32]).collect()
}

/// `count` distinct seats, in random order.
pub fn pick(params: &Params, count: usize, rng: &mut ChaCha20Rng) -> Vec<Seat> {
    let mut seats: Vec<_> = params.seats().collect();
    seats.shuffle(rng);
    seats.truncate(count);
    seats
}

/// The secret a set of shares gives, which nobody but these tests and a recipient ever computes.
pub fn interpolate(seats: &[Seat], shares: &[Scalar]) -> Scalar {
    lagrange(seats, None).unwrap().iter().zip(shares).map(|(coefficient, share)| coefficient * share).sum()
}

pub fn share(key: &KeyPackage) -> Scalar {
    key.signing_share().to_scalar()
}

/// A cohort and, for each secret, its public data and every seat's share.
#[derive(Clone)]
pub struct Cohort {
    pub params: Params,
    pub keys: Vec<EncryptionSecret>,
    pub recipients: Recipients,
    pub publics: Vec<PublicKeyPackage>,
    /// By seat, then by secret.
    pub shares: Vec<Vec<KeyPackage>>,
}

impl Cohort {
    /// A cohort without secrets.
    pub fn new(n: u16, t: u16, rng: &mut ChaCha20Rng) -> Self {
        let params = Params::new(n, t).unwrap();
        let keys: Vec<_> = params.seats().map(|_| EncryptionSecret::random(rng)).collect();
        let recipients = Recipients::new(params, keys.iter().map(EncryptionSecret::public).collect()).unwrap();
        Self { params, keys, recipients, publics: vec![], shares: vec![] }
    }

    /// A cohort after an honest DKG.
    pub fn with_secrets(n: u16, t: u16, count: u8, rng: &mut ChaCha20Rng) -> Self {
        let mut cohort = Self::new(n, t, rng);
        let round = cohort.round(Operation::Dkg, 0, count);
        let deals: Vec<_> = cohort.params.seats().map(|seat| dkg::deal(&round, seat, rng).unwrap()).collect();
        let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
        cohort.publics = dkg::public_packages(&round, &qualified).unwrap();
        cohort.shares = cohort
            .params
            .seats()
            .map(|seat| {
                dkg::key_packages(&round, &qualified, &cohort.publics, seat, cohort.key(seat), rng).unwrap().unwrap()
            })
            .collect();
        cohort
    }

    pub fn round(&self, operation: Operation, run: u64, count: u8) -> Round {
        Round::new(scope(operation, run), ids(count), self.recipients.clone()).unwrap()
    }

    pub fn key(&self, seat: Seat) -> &EncryptionSecret {
        &self.keys[usize::from(seat) - 1]
    }

    pub fn share(&self, seat: Seat, item: usize) -> &KeyPackage {
        &self.shares[usize::from(seat) - 1][item]
    }

    /// Replaces a seat's warden.
    pub fn replace(&mut self, seat: Seat, key: EncryptionSecret, shares: Vec<KeyPackage>) {
        self.keys[usize::from(seat) - 1] = key;
        self.shares[usize::from(seat) - 1] = shares;
        let keys = self.keys.iter().map(EncryptionSecret::public).collect();
        self.recipients = Recipients::new(self.params, keys).unwrap();
    }

    /// A refresh by these dealers.
    pub fn refresh(&mut self, run: u64, dealers: &[Seat], rng: &mut ChaCha20Rng) {
        let round = self.round(Operation::Refresh, run, self.publics.len() as u8);
        let deals: Vec<_> = dealers.iter().map(|&seat| refresh::deal(&round, seat, rng).unwrap()).collect();
        let qualified = refresh::qualify(&round, &deals, &[]).unwrap();
        let publics = refresh::public_packages(&round, &qualified, &self.publics).unwrap();
        let shares = self.params.seats().map(|seat| {
            let old = &self.shares[usize::from(seat) - 1];
            refresh::key_packages(&round, &qualified, &self.publics, &publics, old, self.key(seat), rng)
                .unwrap()
                .unwrap()
        });
        self.shares = shares.collect();
        self.publics = publics;
    }

    pub fn secret(&self, item: usize, rng: &mut ChaCha20Rng) -> Scalar {
        let seats = pick(&self.params, self.params.t(), rng);
        let shares: Vec<_> = seats.iter().map(|&seat| share(self.share(seat, item))).collect();
        interpolate(&seats, &shares)
    }

    /// Every seat holds the share behind `Y_i`, and random sets of `t` seats give `P`, by shares and by public shares.
    pub fn assert_sound(&self, expected: &[Point], rng: &mut ChaCha20Rng) {
        assert_eq!(self.publics.len(), expected.len());
        for (item, (public, expected)) in self.publics.iter().zip(expected).enumerate() {
            assert_eq!(crate::group::public_key(public), *expected);
            for seat in self.params.seats() {
                let own = Point::base(&share(self.share(seat, item)));
                assert_eq!(own, crate::group::public_share(public, seat).unwrap());
            }
            for _ in 0..2 {
                let seats = pick(&self.params, self.params.t(), rng);
                assert_eq!(crate::interpolate_public(public, &seats).unwrap(), *expected);
                assert_eq!(Point::base(&self.secret(item, rng)), *expected);
            }
        }
    }

    pub fn public_keys(&self) -> Vec<Point> {
        self.publics.iter().map(crate::group::public_key).collect()
    }
}

/// Every seat's complaints.
pub fn complaints(
    round: &Round,
    qualified: &crate::Qualified,
    cohort: &Cohort,
    rng: &mut ChaCha20Rng,
) -> Vec<Complaint> {
    cohort.params.seats().flat_map(|seat| round.complaints(qualified, seat, cohort.key(seat), rng).unwrap()).collect()
}
