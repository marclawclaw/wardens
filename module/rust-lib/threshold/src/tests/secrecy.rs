//! What participants see. These tests check the structure the secrecy arguments rest on; they are not proofs.
use std::prelude::v1::*;
use std::vec;

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::Scalar;
use zeroize::Zeroizing;

use super::{ids, rng, scope, share, Cohort, COHORT};
use crate::channel::{Channel, Sender};
use crate::group::{lagrange, public_share};
use crate::repair::{Repair, Split, SplitShare, Sum};
use crate::reshare::Reshare;
use crate::{dkg, refresh, EncryptionSecret, Operation, Point, Round, Scope, Seat, WireScalar};

/// No warden knows a secret: no scalar a warden holds in any operation, received or its own, equals it.
#[test]
fn no_warden_ever_holds_a_secret() {
    let rng = &mut rng(1);
    let (n, t) = (5u16, 3u16);
    let mut cohort = Cohort::new(n, t, rng);
    let mut held: Vec<Scalar> = vec![];

    let round = cohort.round(Operation::Dkg, 1, 1);
    let constants: Vec<_> = (0..n).map(|_| Zeroizing::new(Scalar::random(rng))).collect();
    let deals: Vec<_> =
        (1..=n).map(|seat| round.deal(seat, &constants[usize::from(seat) - 1..][..1], true, rng).unwrap()).collect();
    held.extend(constants.iter().map(|constant| **constant));
    let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
    cohort.publics = dkg::public_packages(&round, &qualified).unwrap();
    for seat in 1..=n {
        for deal in &deals {
            held.push(*round.receive(deal, seat, cohort.key(seat), rng).unwrap().unwrap()[0]);
        }
        let keys = dkg::key_packages(&round, &qualified, &cohort.publics, seat, cohort.key(seat), rng);
        cohort.shares.push(keys.unwrap().unwrap());
    }
    held.extend(cohort.shares.iter().map(|keys| share(&keys[0])));

    // Repair of seat 5 by 1, 2 and 3: every part and every sum.
    let incoming = EncryptionSecret::random(rng);
    let helpers = vec![1, 2, 3];
    let key = incoming.public();
    let repair = Repair::new(COHORT, 2, ids(1), &cohort.publics, &cohort.recipients, 5, helpers.clone(), key).unwrap();
    let splits: Vec<_> = (0..3).map(|i| repair.split(&cohort.shares[i], rng).unwrap()).collect();
    for split in &splits {
        for (position, &helper) in helpers.iter().enumerate() {
            let context = scope(Operation::RepairSplit, 2).batch_context(split.helper);
            let receiver = cohort.key(helper).public();
            let channel = Channel { context, key: split.ephemeral.key, receiver, seat: helper };
            let shared = channel.receive(cohort.key(helper));
            let part = channel.unseal(&ids(1)[0], &shared, &split.secrets[0].parts[position]);
            assert_eq!(Point::base(&part), split.secrets[0].publics[position]);
            held.push(*part);
        }
    }
    let sums: Vec<_> =
        helpers.iter().map(|&seat| repair.sum(seat, cohort.key(seat), &splits, rng).unwrap().unwrap()).collect();
    for sum in &sums {
        let context = scope(Operation::RepairSum, 2).batch_context(sum.helper);
        let channel = Channel { context, key: sum.ephemeral.key, receiver: key, seat: 5 };
        held.push(*channel.unseal(&ids(1)[0], &channel.receive(&incoming), &sum.sums[0]));
    }
    let repaired = repair.recover(&incoming, &splits, &sums, rng).unwrap().unwrap();
    held.push(share(&repaired[0]));
    cohort.replace(5, incoming, repaired);

    let round = cohort.round(Operation::Refresh, 3, 1);
    let deals: Vec<_> = (1..=n).map(|seat| refresh::deal(&round, seat, rng).unwrap()).collect();
    for seat in 1..=n {
        for deal in &deals {
            held.push(*round.receive(deal, seat, cohort.key(seat), rng).unwrap().unwrap()[0]);
        }
    }
    cohort.refresh(4, &[1, 2, 3, 4, 5], rng);
    held.extend(cohort.shares.iter().map(|keys| share(&keys[0])));

    let mut successor = Cohort::new(4, 2, rng);
    let round = Round::new(scope(Operation::Reshare, 5), ids(1), successor.recipients.clone()).unwrap();
    let reshare = Reshare::new(&round, &cohort.publics, vec![1, 2, 3]).unwrap();
    let deals: Vec<_> = (0..3).map(|i| reshare.deal(&cohort.shares[i], rng).unwrap()).collect();
    let weights = lagrange(&[1, 2, 3], None).unwrap();
    held.extend(weights.iter().zip(&cohort.shares).map(|(weight, keys)| weight * share(&keys[0])));
    let qualified = reshare.qualify(&deals, &[]).unwrap();
    successor.publics = reshare.public_packages(&qualified).unwrap();
    for seat in 1..=4 {
        for deal in &deals {
            held.push(*round.receive(deal, seat, successor.key(seat), rng).unwrap().unwrap()[0]);
        }
        let keys = reshare.key_packages(&qualified, &successor.publics, seat, successor.key(seat), rng);
        held.push(share(&keys.unwrap().unwrap()[0]));
    }

    let secret = cohort.secret(0, rng);
    assert_eq!(Point::base(&secret), cohort.public_keys()[0]);
    assert!(held.iter().all(|scalar| *scalar != secret && *scalar != -secret));
}

/// Two scalars under one mask would give away their difference. Everything that tells two ciphertexts apart changes the
/// mask, even under the same Diffie-Hellman point, and a revealed point is evidence in one channel only.
#[test]
fn every_ciphertext_has_its_own_mask() {
    let rng = &mut rng(4);
    let receiver = EncryptionSecret::random(rng);
    let context = [1; 32];
    let sender = Sender::new(&context, rng);
    let shared = sender.shared(&receiver.public());
    let new = |context, seat| Channel { context, key: sender.ephemeral.key, receiver: receiver.public(), seat };
    let mask = |channel: &Channel, secret| channel.seal(&secret, &shared, &Scalar::ZERO).0;
    let channel = new(context, 1);
    let masks = [
        mask(&channel, [1; 32]),
        mask(&channel, [2; 32]),
        mask(&new([2; 32], 1), [1; 32]),
        mask(&new(context, 2), [1; 32]),
    ];
    for (i, mask) in masks.iter().enumerate() {
        assert!(!masks[..i].contains(mask));
    }

    let opening = channel.open(&receiver, rng);
    let matches = |channel: &Channel| {
        channel.matches(&opening, &[1; 32], &channel.seal(&[1; 32], &shared, &Scalar::ONE), &Point::base(&Scalar::ONE))
    };
    assert_eq!(matches(&channel), Some(true));
    assert_eq!(matches(&new([2; 32], 1)), None);
    assert_eq!(matches(&new(context, 2)), None);
}

/// Fewer than `t` shares fit every secret: for any candidate there is a polynomial through them.
#[test]
fn shares_below_the_threshold_fit_any_secret() {
    let rng = &mut rng(2);
    let cohort = Cohort::with_secrets(5, 3, 1, rng);
    let candidate = Scalar::random(rng);
    let known = [1u16, 2].map(|seat| share(cohort.share(seat, 0)));
    // Solve for seat 3's share so that the three give the candidate.
    let weights = lagrange(&[1, 2, 3], None).unwrap();
    let third = (candidate - weights[0] * known[0] - weights[1] * known[1]) * weights[2].invert();
    assert_eq!(super::interpolate(&[1, 2, 3], &[known[0], known[1], third]), candidate);
    assert_ne!(third, share(cohort.share(3, 0)));
}

/// Repair privacy: a simulator that knows only the lost share and public data writes a transcript that the incoming
/// warden accepts and that has the real one's shape. Its random choices fill the same `(t - 1)²` parts the helpers'
/// do, and the same equations fix the rest, so the incoming warden learns nothing beyond the share.
#[test]
fn the_incoming_wardens_view_can_be_simulated() {
    let rng = &mut rng(3);
    let cohort = Cohort::with_secrets(6, 4, 1, rng);
    let (lost, helpers): (Seat, Vec<Seat>) = (2, vec![1, 3, 5, 6]);
    let t = helpers.len();
    let incoming = EncryptionSecret::random(rng);
    let receiver = incoming.public();
    let repair =
        Repair::new(COHORT, 1, ids(1), &cohort.publics, &cohort.recipients, lost, helpers.clone(), receiver).unwrap();

    // All the simulator gets.
    let lost_share = share(cohort.share(lost, 0));
    let public = &cohort.publics[0];
    let weights = lagrange(&helpers, Some(lost)).unwrap();
    let weighted: Vec<EdwardsPoint> = helpers
        .iter()
        .zip(&weights)
        .map(|(&seat, weight)| public_share(public, seat).unwrap().element() * weight)
        .collect();

    let mut sigmas: Vec<_> = (1..t).map(|_| Scalar::random(rng)).collect();
    sigmas.push(lost_share - sigmas.iter().sum::<Scalar>());
    let mut publics = vec![vec![EdwardsPoint::default(); t]; t];
    for j in 0..t - 1 {
        for public in &mut publics[j][..t - 1] {
            *public = EdwardsPoint::mul_base(&Scalar::random(rng));
        }
        publics[j][t - 1] = weighted[j] - publics[j][..t - 1].iter().sum::<EdwardsPoint>();
    }
    for k in 0..t {
        let above: EdwardsPoint = (0..t - 1).map(|j| publics[j][k]).sum();
        publics[t - 1][k] = EdwardsPoint::mul_base(&sigmas[k]) - above;
    }
    let context = |operation, helper| Scope { operation, cohort: COHORT, run: 1 }.batch_context(helper);
    let splits: Vec<_> = helpers
        .iter()
        .zip(&publics)
        .map(|(&helper, row)| Split {
            helper,
            ephemeral: Sender::new(&context(Operation::RepairSplit, helper), rng).ephemeral,
            secrets: vec![SplitShare {
                publics: row.iter().map(|point| Point::new(*point)).collect(),
                // Encrypted to the helpers: random to anyone else.
                parts: row.iter().map(|_| WireScalar(Scalar::random(rng))).collect(),
            }],
        })
        .collect();
    let sums: Vec<_> = helpers
        .iter()
        .zip(&sigmas)
        .map(|(&helper, sigma)| {
            let context = context(Operation::RepairSum, helper);
            let sender = Sender::new(&context, rng);
            let channel = Channel { context, key: sender.ephemeral.key, receiver, seat: lost };
            let sealed = channel.seal(&ids(1)[0], &sender.shared(&receiver), sigma);
            Sum { helper, ephemeral: sender.ephemeral, sums: vec![sealed] }
        })
        .collect();

    assert!(splits.iter().all(|split| repair.check_split(split).is_ok()));
    let repaired = repair.recover(&incoming, &splits, &sums, rng).unwrap().unwrap();
    assert_eq!(share(&repaired[0]), lost_share);
}
