//! Drawing wardens from the pool, by stake, with a beacon nobody controls.
//!
//! Candidate `k` is the warden whose interval holds the point `H(beacon, k) mod S`. A candidate already drawn is
//! skipped, and the first `n` distinct ones are the cohort. The beacon must be fixed after the pool's root is:
//! otherwise whoever knows it could move stake until it liked the draw.
//!
//! A warden's odds at each candidate are its part of the stake, however many wardens it splits that into. Splitting
//! does give more seats than one large warden can take, because one warden takes at most one. At best an owner gets
//! what `n` independent draws give it, which is what cohort sizes are chosen for.
use alloc::vec::Vec;

use crate::hash::hash;
use crate::pool::{self, Interval, Node, Pool, Proof};
use crate::AccountId;

/// Candidates tried for each seat before a draw gives up. Only a pool where a few wardens have nearly all the stake
/// comes near it.
pub const TRIES_PER_SEAT: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Proof(pool::Error),
    /// The proofs are not those of the wardens drawn, in order.
    WrongWarden,
    /// The pool is too small, or too concentrated, to fill the seats.
    Unfilled,
}

impl From<pool::Error> for Error {
    fn from(error: pool::Error) -> Self {
        Error::Proof(error)
    }
}

/// Where candidate `k` falls on a line of length `stake`. The hash is 128 bits longer than any line, so the remainder
/// is uniform for every practical purpose.
pub(crate) fn point(seed: &[u8; 32], k: u64, stake: u128) -> u128 {
    let digest = hash("draw", &[seed, &k.to_le_bytes()]);
    let (low, high) = digest.split_at(16);
    let [low, high] = [low, high].map(|half| u128::from_le_bytes(half.try_into().expect("16 bytes")));
    remainder(high, low, stake)
}

/// `(high·2^128 + low) mod m`.
fn remainder(high: u128, low: u128, m: u128) -> u128 {
    (0..128).rev().fold(high % m, |rest, bit| {
        // rest < m, so 2·rest + 1 overflows at most once, and one subtraction brings it back under m.
        let carry = rest >> 127 == 1;
        let doubled = rest << 1 | (low >> bit & 1);
        if carry || doubled >= m {
            doubled.wrapping_sub(m)
        } else {
            doubled
        }
    })
}

/// Walks the candidates and asks `next` for each one not drawn yet.
fn walk(
    root: &Node,
    beacon: &[u8; 32],
    seats: usize,
    mut next: impl FnMut(u128) -> Result<Interval, Error>,
) -> Result<Vec<Interval>, Error> {
    let mut drawn: Vec<Interval> = Vec::with_capacity(seats);
    if root.stake == 0 {
        return Err(Error::Unfilled);
    }
    for k in 0..seats.saturating_mul(TRIES_PER_SEAT) {
        if drawn.len() == seats {
            break;
        }
        let point = point(beacon, k as u64, root.stake);
        if drawn.iter().any(|interval| interval.contains(point)) {
            continue;
        }
        let interval = next(point)?;
        if !interval.contains(point) {
            return Err(Error::WrongWarden);
        }
        drawn.push(interval);
    }
    if drawn.len() < seats {
        return Err(Error::Unfilled);
    }
    Ok(drawn)
}

/// Checks a draw of `seats` wardens: one proof for each, in the order drawn. Returns them in that order.
pub fn verify(root: &Node, beacon: &[u8; 32], seats: usize, proofs: &[Proof]) -> Result<Vec<AccountId>, Error> {
    if proofs.len() != seats {
        return Err(Error::WrongWarden);
    }
    let mut proofs = proofs.iter();
    let drawn = walk(root, beacon, seats, |_| {
        proofs.next().ok_or(Error::WrongWarden)?.verify(root)?.ok_or(Error::WrongWarden)
    })?;
    Ok(drawn.iter().map(|interval| interval.warden).collect())
}

/// Draws until a warden comes up that is none of `others`. Returns it.
fn walk_past(
    root: &Node,
    beacon: &[u8; 32],
    others: &[AccountId],
    mut next: impl FnMut(u128) -> Result<Interval, Error>,
) -> Result<AccountId, Error> {
    // The same walk, for as many seats as it takes: it stops at the first that is not one of them.
    let mut found = None;
    let walked = walk(root, beacon, others.len() + 1, |point| {
        if found.is_some() {
            return Err(Error::Unfilled);
        }
        let interval = next(point)?;
        found = Some(interval.warden).filter(|warden| !others.contains(warden));
        Ok(interval)
    });
    match found {
        Some(warden) => Ok(warden),
        None => Err(walked.err().unwrap_or(Error::Unfilled)),
    }
}

/// Checks the draw of one warden more, for a cohort of `others`: a proof for each warden drawn, up to the first that is
/// not one of them. Returns that one.
pub fn verify_other(
    root: &Node,
    beacon: &[u8; 32],
    others: &[AccountId],
    proofs: &[Proof],
) -> Result<AccountId, Error> {
    let mut proofs = proofs.iter();
    let found = walk_past(root, beacon, others, |point| {
        let interval = proofs.next().ok_or(Error::WrongWarden)?.verify(root)?.ok_or(Error::WrongWarden)?;
        if !interval.contains(point) {
            return Err(Error::WrongWarden);
        }
        Ok(interval)
    })?;
    proofs.next().is_none().then_some(found).ok_or(Error::WrongWarden)
}

/// The proofs of such a draw.
pub fn prove_other(pool: &Pool, beacon: &[u8; 32], others: &[AccountId]) -> Result<Vec<Proof>, Error> {
    let (root, _) = pool.prove(&[])?;
    let mut slots = Vec::new();
    walk_past(&root, beacon, others, |point| {
        let slot = pool.find(point).ok_or(Error::Unfilled)?;
        slots.push(slot);
        pool.prove(&[slot])?.1[0].verify(&root)?.ok_or(Error::WrongWarden)
    })?;
    Ok(pool.prove(&slots)?.1)
}

/// The proofs of a draw, for whoever posts it.
pub fn prove(pool: &Pool, beacon: &[u8; 32], seats: usize) -> Result<Vec<Proof>, Error> {
    let (root, _) = pool.prove(&[])?;
    let mut slots = Vec::with_capacity(seats);
    walk(&root, beacon, seats, |point| {
        let slot = pool.find(point).ok_or(Error::Unfilled)?;
        slots.push(slot);
        pool.prove(&[slot])?.1[0].verify(&root)?.ok_or(Error::WrongWarden)
    })?;
    Ok(pool.prove(&slots)?.1)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::prelude::v1::*;

    use super::*;
    use crate::pool::Leaf;

    fn pool(stakes: &[u128]) -> Pool {
        let leaf = |(i, &stake): (usize, &u128)| Some(Leaf { warden: [i as u8 + 1; 32], stake });
        Pool::new(stakes.iter().enumerate().map(leaf).collect())
    }

    #[test]
    fn a_draw_gives_distinct_wardens_and_one_answer() {
        let pool = pool(&[5, 0, 100, 7, 7, 30, 1, 60, 60, 2]);
        let (root, _) = pool.prove(&[]).unwrap();
        let mut coincidences = 0;
        for beacon in 0..50 {
            let beacon = [beacon; 32];
            let proofs = prove(&pool, &beacon, 5).unwrap();
            let drawn = verify(&root, &beacon, 5, &proofs).unwrap();
            assert_eq!(drawn.iter().collect::<BTreeSet<_>>().len(), 5);
            assert!(!drawn.contains(&[2; 32]), "a warden without stake is never drawn");

            // No other set, order, count or beacon passes.
            let mut other = proofs.clone();
            other.swap(0, 1);
            assert_eq!(verify(&root, &beacon, 5, &other), Err(Error::WrongWarden));
            assert_eq!(verify(&root, &beacon, 4, &proofs), Err(Error::WrongWarden));
            assert_eq!(verify(&root, &beacon, 5, &proofs[1..]), Err(Error::WrongWarden));
            let spare = (0..10).find(|&slot| proofs.iter().all(|proof| proof.slot != slot)).unwrap();
            let mut other = proofs.clone();
            other[4] = pool.prove(&[spare]).unwrap().1.remove(0);
            assert_eq!(verify(&root, &beacon, 5, &other), Err(Error::WrongWarden));
            // Another beacon may happen to draw the same wardens in the same order; only then do the proofs hold.
            let beacon = [beacon[0] + 100; 32];
            let same = prove(&pool, &beacon, 5).unwrap() == proofs;
            assert_eq!(verify(&root, &beacon, 5, &proofs).is_ok(), same);
            coincidences += u32::from(same);
        }
        assert!(coincidences < 10, "{coincidences} of 50");
    }

    #[test]
    fn a_pool_that_cannot_fill_the_seats_is_refused() {
        for stakes in [&[][..], &[0, 0, 0], &[5, 5], &[u128::MAX - 2, 1, 1]] {
            assert_eq!(prove(&pool(stakes), &[1; 32], 3), Err(Error::Unfilled));
        }
    }

    #[test]
    fn remainders_are_exact() {
        let m = u128::MAX - 158;
        // 2^128 mod m is 159.
        assert_eq!(remainder(1, 0, m), 159);
        assert_eq!(remainder(0, m, m), 0);
        assert_eq!(remainder(0, m - 1, m), m - 1);
        assert_eq!(remainder(2, 5, m), 323);
        assert_eq!(remainder(u128::MAX, u128::MAX, 1), 0);
        assert_eq!(remainder(7, 9, 10), ((7 * (u128::MAX % 10 + 1)) + 9) % 10);
    }

    /// An owner's odds at a candidate are its stake's, however it splits the stake.
    #[test]
    fn splitting_stake_does_not_change_the_odds_at_a_candidate() {
        let whole = pool(&[300, 200, 250, 250]);
        let split = pool(&[100, 100, 100, 200, 250, 250]);
        let trials = 20_000u32;
        let count = |pool: &Pool, own: usize| {
            let mut hits = BTreeMap::new();
            for trial in 0..trials {
                let beacon = hash("trial", &[&trial.to_le_bytes()]);
                *hits.entry(pool.find(point(&beacon, 0, 1000)).unwrap()).or_insert(0u32) += 1;
            }
            (0..own as u16).map(|slot| hits[&slot]).sum::<u32>()
        };
        let (whole, split) = (count(&whole, 1), count(&split, 3));
        assert_eq!(whole, split);
        // Five standard deviations around 30 %.
        let expected = f64::from(trials) * 0.3;
        assert!((f64::from(whole) - expected).abs() < 5.0 * (expected * 0.7).sqrt());
    }

    /// What splitting does change: one warden takes one seat at most, several may take several. The collusion
    /// odds assume the worst case, independent draws, which no split exceeds.
    #[test]
    fn splitting_stake_gains_no_more_than_independent_draws() {
        let (seats, trials) = (4, 2_000u32);
        let average = |own: usize, parts: &[u128]| {
            let pool = pool(parts);
            let (root, _) = pool.prove(&[]).unwrap();
            let mut taken = 0;
            for trial in 0..trials {
                let beacon = hash("trial", &[&trial.to_le_bytes()]);
                let drawn = walk(&root, &beacon, seats, |point| {
                    Ok(pool.prove(&[pool.find(point).unwrap()])?.1[0].verify(&root)?.unwrap())
                });
                taken += drawn.unwrap().iter().filter(|seat| usize::from(seat.warden[0]) <= own).count();
            }
            taken as f64 / f64::from(trials)
        };
        // 30 % of the stake, against 35 wardens with 2 % each.
        let others = [20u128; 35];
        let whole = average(1, &[&[300][..], &others].concat());
        let split = average(15, &[&[20u128; 15][..], &others].concat());
        assert!(whole < 1.0 && whole < split);
        assert!((split - 0.3 * seats as f64).abs() < 0.1, "{split}");
    }
}
