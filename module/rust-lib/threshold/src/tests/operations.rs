//! Every operation, one after the other, for each cohort size, every threshold, random absences and bad dealers.
use std::collections::BTreeMap;
use std::prelude::v1::*;
use std::vec;

use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::Scalar;
use rand::Rng;

use super::{complaints, ids, interpolate, pick, rng, scope, share, ChaCha20Rng, Cohort, COHORT};
use crate::derive::Derivation;
use crate::release::Release;
use crate::repair::Repair;
use crate::reshare::Reshare;
use crate::{dkg, Deal, EncryptionSecret, Error, Fault, Operation, Point, Round, Suite, Verdict};

const SECRETS: u8 = 2;

/// Makes a deal's share for one seat wrong, in one secret.
fn spoil(deal: &mut Deal, n: usize, rng: &mut ChaCha20Rng) -> Fault {
    let (item, seat) = (rng.gen_range(0..deal.secrets.len()), rng.gen_range(0..n));
    deal.secrets[item].shares[seat].0 += Scalar::ONE;
    Fault::BadShare { seat: seat as u16 + 1, item: item as u32 }
}

/// A DKG where some seats are away and, if the threshold leaves room, one dealer cheats a seat.
fn generate(n: u16, t: u16, rng: &mut ChaCha20Rng) -> Cohort {
    let mut cohort = Cohort::new(n, t, rng);
    let round = cohort.round(Operation::Dkg, 1, SECRETS);
    let count = rng.gen_range(cohort.params.t()..=cohort.params.n());
    let dealers = pick(&cohort.params, count, rng);
    let mut deals: Vec<_> = dealers.iter().map(|&seat| dkg::deal(&round, seat, rng).unwrap()).collect();
    let fault = (count > cohort.params.t()).then(|| (dealers[0], spoil(&mut deals[0], cohort.params.n(), rng)));

    let first = dkg::qualify(&round, &deals, &[]).unwrap();
    assert!(first.faults.is_empty());
    let complaints = complaints(&round, &first, &cohort, rng);
    let qualified = dkg::qualify(&round, &deals, &complaints).unwrap();
    assert_eq!(qualified.faults, fault.into_iter().collect::<Vec<_>>());
    assert!(qualified.unfounded.is_empty());
    assert_eq!(qualified.dealers().len(), count - qualified.faults.len());

    cohort.publics = dkg::public_packages(&round, &qualified).unwrap();
    // Every seat gets its shares, whether it dealt or not.
    cohort.shares = cohort
        .params
        .seats()
        .map(|seat| {
            dkg::key_packages(&round, &qualified, &cohort.publics, seat, cohort.key(seat), rng).unwrap().unwrap()
        })
        .collect();
    cohort
}

/// The shares are FROST key packages: `t` of them sign.
fn sign(cohort: &Cohort, rng: &mut ChaCha20Rng) {
    let message = b"wardens";
    let seats = pick(&cohort.params, cohort.params.t(), rng);
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();
    for &seat in &seats {
        let key = cohort.share(seat, 0);
        let (nonce, commitment) = frost_core::round1::commit::<Suite, _>(key.signing_share(), rng);
        nonces.insert(seat, nonce);
        commitments.insert(*key.identifier(), commitment);
    }
    let package = frost_core::SigningPackage::new(commitments, message);
    let shares = seats
        .iter()
        .map(|seat| {
            let key = cohort.share(*seat, 0);
            (*key.identifier(), frost_core::round2::sign(&package, &nonces[seat], key).unwrap())
        })
        .collect();
    let signature = frost_core::aggregate(&package, &shares, &cohort.publics[0]).unwrap();
    cohort.publics[0].verifying_key().verify(message, &signature).unwrap();
}

/// A release to a recipient, with a bad contribution if the threshold leaves room.
fn release(cohort: &Cohort, rng: &mut ChaCha20Rng) {
    let recipient = EncryptionSecret::random(rng);
    let release =
        Release::new(scope(Operation::Release, 2), ids(1)[0], &cohort.publics[0], recipient.public()).unwrap();
    let count = rng.gen_range(cohort.params.t()..=cohort.params.n());
    let seats = pick(&cohort.params, count, rng);
    let mut bundle: Vec<_> =
        seats.iter().map(|&seat| release.contribute(cohort.share(seat, 0), rng).unwrap()).collect();
    let cheat = count > cohort.params.t();
    if cheat {
        bundle[0].share.0 += Scalar::ONE;
    }
    assert!(bundle.iter().all(|contribution| release.check(contribution).is_ok()));
    let opened = release.open_bundle(&bundle, &recipient, rng).unwrap();
    let secret = opened.secret.unwrap();
    assert_eq!(*secret, cohort.secret(0, rng));
    assert_eq!(Point::base(&secret), cohort.public_keys()[0]);
    assert!(opened.faults.is_empty());
    assert_eq!(opened.complaints.len(), usize::from(cheat));
    for (seat, opening) in &opened.complaints {
        assert_eq!(*seat, seats[0]);
        assert_eq!(release.judge(&bundle[0], opening), Ok(Verdict::Upheld(Fault::BadShare { seat: *seat, item: 0 })));
    }
    // One good contribution short, nothing opens.
    let short = &bundle[usize::from(cheat)..][..cohort.params.t() - 1];
    assert!(release.open_bundle(short, &recipient, rng).unwrap().secret.is_none());
}

fn derive(cohort: &Cohort, rng: &mut ChaCha20Rng) {
    let base = Point::new(EdwardsPoint::mul_base(&Scalar::random(rng)));
    let derivation = Derivation::new(scope(Operation::Derive, 3), ids(1)[0], &cohort.publics[0], base).unwrap();
    let count = rng.gen_range(cohort.params.t()..=cohort.params.n());
    let seats = pick(&cohort.params, count, rng);
    let mut parts: Vec<_> = seats.iter().map(|&seat| derivation.part(cohort.share(seat, 0), rng).unwrap()).collect();
    let expected = Point::new(base.element() * cohort.secret(0, rng));
    assert_eq!(derivation.combine(&parts).unwrap(), (expected, vec![]));
    parts[0].value = base;
    let faults = vec![(seats[0], Fault::ValueProof)];
    if count > cohort.params.t() {
        assert_eq!(derivation.combine(&parts).unwrap(), (expected, faults));
    } else {
        let (needed, have) = (count, count - 1);
        assert_eq!(derivation.combine(&parts), Err(Error::NotEnough { needed, have, faults }));
    }
}

fn handover(cohort: &mut Cohort, rng: &mut ChaCha20Rng) {
    let seat = pick(&cohort.params, 1, rng)[0];
    let incoming = EncryptionSecret::random(rng);
    let mut shares = vec![];
    for (item, secret) in ids(SECRETS).into_iter().enumerate() {
        let public = &cohort.publics[item];
        let handover = Release::new(scope(Operation::Handover, 4), secret, public, incoming.public()).unwrap();
        let contribution = handover.contribute(cohort.share(seat, item), rng).unwrap();
        shares.push(handover.open(&contribution, &incoming, rng).unwrap().unwrap());
        let mut bad = contribution;
        bad.share.0 += Scalar::ONE;
        let opening = handover.open(&bad, &incoming, rng).unwrap().unwrap_err();
        assert_eq!(handover.judge(&bad, &opening), Ok(Verdict::Upheld(Fault::BadShare { seat, item: 0 })));
    }
    cohort.replace(seat, incoming, shares);
}

/// Repairs a seat for a new warden, after a first attempt that a bad helper spoils if there is another to take over.
fn repair(cohort: &mut Cohort, rng: &mut ChaCha20Rng) {
    let t = cohort.params.t();
    let order = pick(&cohort.params, cohort.params.n(), rng);
    let (lost, others) = (order[0], &order[1..]);
    let incoming = EncryptionSecret::random(rng);
    let repair = |run, helpers: &[u16]| {
        Repair::new(
            COHORT,
            run,
            ids(SECRETS),
            &cohort.publics,
            &cohort.recipients,
            lost,
            helpers.to_vec(),
            incoming.public(),
        )
    };
    if others.len() < t {
        assert!(matches!(repair(5, others), Err(Error::InvalidSeat)));
        return;
    }
    let mut helpers = others[..t].to_vec();
    if others.len() > t {
        let cheat = helpers[0];
        let attempt = repair(5, &helpers).unwrap();
        let mut splits: Vec<_> =
            helpers.iter().map(|&seat| attempt.split(&cohort.shares[usize::from(seat) - 1], rng).unwrap()).collect();
        splits[0].secrets[1].parts[0].0 += Scalar::ONE;
        let victim = *helpers.iter().min().unwrap();
        let complaint = attempt.sum(victim, cohort.key(victim), &splits, rng).unwrap().unwrap_err();
        assert_eq!((complaint.accused, complaint.seat, complaint.item), (cheat, victim, 1));
        let verdict = Verdict::Upheld(Fault::BadShare { seat: victim, item: 1 });
        assert_eq!(attempt.judge_split(&splits[0], &complaint), Ok(verdict));
        helpers[0] = others[t];
    }
    let attempt = repair(6, &helpers).unwrap();
    let splits: Vec<_> =
        helpers.iter().map(|&seat| attempt.split(&cohort.shares[usize::from(seat) - 1], rng).unwrap()).collect();
    let sums: Vec<_> =
        helpers.iter().map(|&seat| attempt.sum(seat, cohort.key(seat), &splits, rng).unwrap().unwrap()).collect();
    let mut bad = sums.clone();
    bad[0].sums[0].0 += Scalar::ONE;
    let complaint = attempt.recover(&incoming, &splits, &bad, rng).unwrap().unwrap_err();
    let verdict = Verdict::Upheld(Fault::BadShare { seat: lost, item: 0 });
    assert_eq!(attempt.judge_sum(&splits, &bad[0], &complaint), Ok(verdict));

    let shares = attempt.recover(&incoming, &splits, &sums, rng).unwrap().unwrap();
    for (item, repaired) in shares.iter().enumerate() {
        assert_eq!(share(repaired), share(cohort.share(lost, item)));
    }
    cohort.replace(lost, incoming, shares);
}

/// Hands the secrets to a cohort of another shape, after a first attempt that a bad dealer spoils if there is another
/// to take over.
fn reshare(cohort: &Cohort, rng: &mut ChaCha20Rng) -> Cohort {
    let n = rng.gen_range(2..=32);
    let mut successor = Cohort::new(n, rng.gen_range(2..=n), rng);
    let round = |run| Round::new(scope(Operation::Reshare, run), ids(SECRETS), successor.recipients.clone()).unwrap();
    let count = rng.gen_range(cohort.params.t()..=cohort.params.n());
    let mut dealers = pick(&cohort.params, count, rng);
    if count > cohort.params.t() {
        let round = round(7);
        let attempt = Reshare::new(&round, &cohort.publics, dealers.clone()).unwrap();
        let mut deals: Vec<_> =
            dealers.iter().map(|&seat| attempt.deal(&cohort.shares[usize::from(seat) - 1], rng).unwrap()).collect();
        let fault = spoil(&mut deals[0], successor.params.n(), rng);
        let first = attempt.qualify(&deals, &[]).unwrap();
        let complaints = complaints(&round, &first, &successor, rng);
        let blamed = attempt.qualify(&deals, &complaints).unwrap_err();
        assert_eq!(blamed, Error::Blamed(vec![(dealers[0], fault)]));
        dealers.remove(0);
    }
    let round = round(8);
    let attempt = Reshare::new(&round, &cohort.publics, dealers.clone()).unwrap();
    let deals: Vec<_> =
        dealers.iter().map(|&seat| attempt.deal(&cohort.shares[usize::from(seat) - 1], rng).unwrap()).collect();
    let qualified = attempt.qualify(&deals, &[]).unwrap();
    successor.publics = attempt.public_packages(&qualified).unwrap();
    successor.shares = successor
        .params
        .seats()
        .map(|seat| {
            attempt.key_packages(&qualified, &successor.publics, seat, successor.key(seat), rng).unwrap().unwrap()
        })
        .collect();
    successor
}

/// A secret's whole life, at one size and threshold.
fn life(n: u16, t: u16) {
    let rng = &mut rng(u64::from(n) << 16 | u64::from(t));
    let mut cohort = generate(n, t, rng);
    let expected = cohort.public_keys();
    let secrets = [cohort.secret(0, rng), cohort.secret(1, rng)];
    assert_ne!(expected[0], expected[1]);
    cohort.assert_sound(&expected, rng);
    sign(&cohort, rng);
    release(&cohort, rng);
    derive(&cohort, rng);

    handover(&mut cohort, rng);
    cohort.assert_sound(&expected, rng);
    repair(&mut cohort, rng);
    cohort.assert_sound(&expected, rng);

    let old = cohort.clone();
    let count = rng.gen_range(cohort.params.t()..=cohort.params.n());
    let dealers = pick(&cohort.params, count, rng);
    cohort.refresh(9, &dealers, rng);
    cohort.assert_sound(&expected, rng);
    sign(&cohort, rng);
    // Old shares die: t - 1 new ones and an old one give something else.
    for (item, secret) in secrets.iter().enumerate() {
        let seats = pick(&cohort.params, cohort.params.t(), rng);
        let mut shares: Vec<_> = seats.iter().map(|&seat| share(cohort.share(seat, item))).collect();
        assert_eq!(interpolate(&seats, &shares), *secret);
        shares[0] = share(old.share(seats[0], item));
        assert_ne!(interpolate(&seats, &shares), *secret);
    }

    let successor = reshare(&cohort, rng);
    successor.assert_sound(&expected, rng);
    assert_eq!([successor.secret(0, rng), successor.secret(1, rng)], secrets);
    release(&successor, rng);
}

fn every_threshold(n: u16) {
    std::thread::scope(|threads| {
        let workers: u16 = 4;
        for worker in 0..workers {
            threads.spawn(move || (2..=n).filter(|t| t % workers == worker).for_each(|t| life(n, t)));
        }
    });
}

#[test]
fn life_of_4() {
    every_threshold(4);
}

#[test]
fn life_of_16() {
    every_threshold(16);
}

#[test]
fn life_of_32() {
    every_threshold(32);
}
