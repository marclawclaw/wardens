//! What the engine refuses, and whom it blames.
use std::prelude::v1::*;
use std::vec;

use borsh::BorshDeserialize;
use curve25519_dalek::constants::EIGHT_TORSION;
use curve25519_dalek::Scalar;
use zeroize::Zeroizing;

use super::{complaints, ids, rng, scope, Cohort, COHORT};
use crate::derive::Derivation;
use crate::release::{Contribution, Release};
use crate::repair::Repair;
use crate::reshare::Reshare;
use crate::{
    dkg, possession, refresh, Complaint, EncryptionSecret, Error, Fault, Operation, Params, Point, Recipients, Round,
    Verdict, WireScalar,
};

/// Without its proof, an ephemeral key copied from an honest warden would turn the complaint against the copy into the
/// honest share's decryption.
#[test]
fn a_copied_ephemeral_key_is_refused_not_complained_about() {
    let rng = &mut rng(1);
    let cohort = Cohort::with_secrets(4, 3, 1, rng);
    let recipient = EncryptionSecret::random(rng);
    let release =
        Release::new(scope(Operation::Release, 1), ids(1)[0], &cohort.publics[0], recipient.public()).unwrap();
    let honest = release.contribute(cohort.share(1, 0), rng).unwrap();
    let copy = Contribution { seat: 2, ephemeral: honest.ephemeral, share: WireScalar(Scalar::ONE) };
    assert_eq!(release.check(&copy), Err(Fault::EphemeralProof));
    let blamed = Error::Blamed(vec![(2, Fault::EphemeralProof)]);
    assert_eq!(release.open(&copy, &recipient, rng).unwrap_err(), blamed);
    let opened = release.open_bundle(&[copy], &recipient, rng).unwrap();
    assert!(opened.complaints.is_empty());

    // The same from a release of another secret to the same recipient.
    let other = Release::new(scope(Operation::Release, 1), ids(2)[1], &cohort.publics[0], recipient.public()).unwrap();
    assert_eq!(other.check(&honest), Err(Fault::EphemeralProof));

    // And in a DKG, where the complaint would open every share the honest dealer sent the complaining seat.
    let round = cohort.round(Operation::Dkg, 1, 1);
    let mut deals: Vec<_> = (1..=4).map(|seat| dkg::deal(&round, seat, rng).unwrap()).collect();
    deals[1].ephemeral = deals[0].ephemeral;
    let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
    assert_eq!(qualified.faults, vec![(2, Fault::EphemeralProof)]);
    assert!(complaints(&round, &qualified, &cohort, rng).is_empty());
}

#[test]
fn faults_anyone_can_see_need_no_complaint() {
    let rng = &mut rng(2);
    let cohort = Cohort::new(8, 3, rng);
    let round = cohort.round(Operation::Dkg, 1, 2);
    let mut deals: Vec<_> = (1..=8).map(|seat| dkg::deal(&round, seat, rng).unwrap()).collect();
    // A proof of knowledge made by another dealer, a missing one, and one for another secret.
    deals[0].secrets[0].proof = deals[1].secrets[0].proof;
    deals[1].secrets[0].proof = None;
    let swapped = deals[2].secrets[1].clone();
    deals[2].secrets[0] = swapped;
    // A polynomial of too high a degree.
    let extra = deals[3].secrets[0].commitments[0];
    deals[3].secrets[0].commitments.push(extra);
    // Two deals.
    let second = dkg::deal(&round, 5, rng).unwrap();
    deals.push(second);
    let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
    let expected = vec![
        (1, Fault::ConstantProof),
        (2, Fault::Malformed),
        (3, Fault::ConstantProof),
        (4, Fault::Malformed),
        (5, Fault::Equivocated),
    ];
    assert_eq!(qualified.faults, expected);
    assert_eq!(qualified.dealers(), vec![6, 7, 8]);

    // Order does not matter, and one fault more leaves too few dealers.
    deals.reverse();
    assert_eq!(dkg::qualify(&round, &deals, &[]).unwrap().faults, expected);
    deals.retain(|deal| deal.dealer != 8);
    let error = dkg::qualify(&round, &deals, &[]).unwrap_err();
    assert_eq!(error, Error::NotEnough { needed: 3, have: 2, faults: expected });
}

/// The rogue-key attack: a dealer that picks its commitment last, to cancel the others'.
#[test]
fn a_dealer_cannot_choose_the_public_key() {
    let rng = &mut rng(3);
    let cohort = Cohort::new(4, 2, rng);
    let round = cohort.round(Operation::Dkg, 1, 1);
    let mut deals: Vec<_> = (1..=4).map(|seat| dkg::deal(&round, seat, rng).unwrap()).collect();
    let chosen = Scalar::random(rng);
    let others: Point = Point::new(deals[..3].iter().map(|deal| *deal.secrets[0].commitments[0].element()).sum());
    deals[3].secrets[0].commitments[0] = Point::new(Point::base(&chosen).element() - others.element());
    let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
    assert_eq!(qualified.faults, vec![(4, Fault::ConstantProof)]);
}

#[test]
fn deals_hold_only_in_their_own_run() {
    let rng = &mut rng(4);
    let cohort = Cohort::new(4, 2, rng);
    let deals: Vec<_> =
        (1..=4).map(|seat| dkg::deal(&cohort.round(Operation::Dkg, 1, 1), seat, rng).unwrap()).collect();
    let error = dkg::qualify(&cohort.round(Operation::Dkg, 2, 1), &deals, &[]).unwrap_err();
    assert!(matches!(error, Error::NotEnough { have: 0, .. }));
    let refresh = cohort.round(Operation::Refresh, 1, 1);
    assert_eq!(dkg::qualify(&refresh, &deals, &[]).unwrap_err(), Error::WrongOperation);
    assert!(matches!(refresh::qualify(&refresh, &deals, &[]), Err(Error::NotEnough { have: 0, .. })));
}

#[test]
fn complaints_need_evidence() {
    let rng = &mut rng(5);
    let cohort = Cohort::new(4, 2, rng);
    let round = cohort.round(Operation::Dkg, 1, 1);
    let deals: Vec<_> = (1..=4).map(|seat| dkg::deal(&round, seat, rng).unwrap()).collect();

    // Seat 2 complains about the correct share dealer 1 sent it.
    let key = cohort.key(2);
    let mut spoiled = deals[0].clone();
    spoiled.secrets[0].shares[1].0 += Scalar::ONE;
    let unfounded = round.receive(&spoiled, 2, key, rng).unwrap().unwrap_err();
    assert_eq!(round.judge(&deals[0], &unfounded), Ok(Verdict::Unfounded));
    let qualified = dkg::qualify(&round, &deals, &[unfounded]).unwrap();
    assert_eq!((qualified.dealers().len(), &qualified.unfounded), (4, &vec![2]));

    // A complaint in another's name, with another point, or about nothing.
    let mut forged = unfounded;
    forged.opening.shared = Point::base(&Scalar::from(9u8));
    let cases = [
        Complaint { seat: 3, ..unfounded },
        Complaint { seat: 5, ..unfounded },
        Complaint { seat: 0, ..unfounded },
        Complaint { item: 1, ..unfounded },
        Complaint { accused: 2, ..unfounded },
        forged,
    ];
    for complaint in cases {
        assert_eq!(round.judge(&deals[0], &complaint), Err(Error::InvalidComplaint));
    }
    let qualified = dkg::qualify(&round, &deals, &cases).unwrap();
    assert!(qualified.faults.is_empty() && qualified.unfounded.is_empty());
}

/// A share found wrong only when a seat computes its key package still yields the evidence.
#[test]
fn a_late_complaint_still_names_the_dealer() {
    let rng = &mut rng(6);
    let cohort = Cohort::new(4, 2, rng);
    let round = cohort.round(Operation::Dkg, 1, 1);
    let mut deals: Vec<_> = (1..=4).map(|seat| dkg::deal(&round, seat, rng).unwrap()).collect();
    deals[2].secrets[0].shares[3].0 += Scalar::ONE;
    let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
    let publics = dkg::public_packages(&round, &qualified).unwrap();
    assert!(dkg::key_packages(&round, &qualified, &publics, 1, cohort.key(1), rng).unwrap().is_ok());
    let complaint = dkg::key_packages(&round, &qualified, &publics, 4, cohort.key(4), rng).unwrap().unwrap_err();
    let qualified = dkg::qualify(&round, &deals, &[complaint]).unwrap();
    assert_eq!(qualified.faults, vec![(3, Fault::BadShare { seat: 4, item: 0 })]);
}

#[test]
fn a_refresh_cannot_move_the_public_key() {
    let rng = &mut rng(7);
    let cohort = Cohort::with_secrets(4, 2, 1, rng);
    let round = cohort.round(Operation::Refresh, 1, 1);
    let mut deals: Vec<_> = (1..=3).map(|seat| refresh::deal(&round, seat, rng).unwrap()).collect();
    deals.push(round.deal(4, &[Zeroizing::new(Scalar::ONE)], false, rng).unwrap());
    let qualified = refresh::qualify(&round, &deals, &[]).unwrap();
    assert_eq!(qualified.faults, vec![(4, Fault::WrongConstant)]);
    let publics = refresh::public_packages(&round, &qualified, &cohort.publics).unwrap();
    assert_eq!(publics[0].verifying_key(), cohort.publics[0].verifying_key());

    // A refresh by fewer than `t` dealers could be one that colluders know in full.
    let error = refresh::qualify(&round, &deals[2..], &[]).unwrap_err();
    assert_eq!(error, Error::NotEnough { needed: 2, have: 1, faults: vec![(4, Fault::WrongConstant)] });
}

#[test]
fn a_reshare_blames_wrong_and_silent_dealers() {
    let rng = &mut rng(8);
    let cohort = Cohort::with_secrets(5, 3, 1, rng);
    let successor = Cohort::new(4, 2, rng);
    let round = Round::new(scope(Operation::Reshare, 1), ids(1), successor.recipients.clone()).unwrap();
    let reshare = Reshare::new(&round, &cohort.publics, vec![5, 1, 3, 4]).unwrap();
    let mut deals: Vec<_> =
        [1u16, 3].iter().map(|&seat| reshare.deal(&cohort.shares[usize::from(seat) - 1], rng).unwrap()).collect();
    deals.push(round.deal(4, &[Zeroizing::new(Scalar::ONE)], false, rng).unwrap());
    // Seat 2 is not in the set: what it sends changes nothing.
    deals.push(round.deal(2, &[Zeroizing::new(Scalar::ONE)], false, rng).unwrap());
    let error = reshare.qualify(&deals, &[]).unwrap_err();
    assert_eq!(error, Error::Blamed(vec![(4, Fault::WrongConstant), (5, Fault::Missing)]));
    assert_eq!(reshare.deal(&cohort.shares[1], rng).unwrap_err(), Error::InvalidSeat);
    assert!(matches!(Reshare::new(&round, &cohort.publics, vec![1, 2]), Err(Error::NotEnough { .. })));
    assert!(matches!(Reshare::new(&round, &cohort.publics, vec![1, 2, 2]), Err(Error::InvalidSeat)));
}

#[test]
fn a_repair_blames_whoever_spoils_it() {
    let rng = &mut rng(9);
    let cohort = Cohort::with_secrets(5, 3, 1, rng);
    let incoming = EncryptionSecret::random(rng);
    let new = |lost, helpers| {
        Repair::new(COHORT, 1, ids(1), &cohort.publics, &cohort.recipients, lost, helpers, incoming.public())
    };
    for helpers in [vec![1, 2], vec![1, 2, 3, 4], vec![1, 2, 5], vec![1, 2, 2], vec![1, 2, 6], vec![0, 1, 2]] {
        assert!(matches!(new(5, helpers), Err(Error::InvalidSeat)));
    }
    let repair = new(5, vec![3, 1, 2]).unwrap();
    let splits: Vec<_> = (0..3).map(|i| repair.split(&cohort.shares[i], rng).unwrap()).collect();
    let sums: Vec<_> = (1..=3).map(|seat| repair.sum(seat, cohort.key(seat), &splits, rng).unwrap().unwrap()).collect();

    // Parts that are consistent with one another but not with the helper's public share.
    let mut wrong = splits.clone();
    wrong[0].secrets[0].publics[0] = Point::base(&Scalar::ONE);
    let blamed = |seat, fault| Error::Blamed(vec![(seat, fault)]);
    let error = repair.sum(2, cohort.key(2), &wrong, rng).unwrap_err();
    assert_eq!(error, blamed(1, Fault::WrongParts));
    let error = repair.sum(2, cohort.key(2), &splits[..2], rng).unwrap_err();
    assert_eq!(error, blamed(3, Fault::Missing));
    let error = repair.recover(&incoming, &splits, &sums[1..], rng).unwrap_err();
    assert_eq!(error, blamed(1, Fault::Missing));
    let mut copied = sums.clone();
    copied[1].ephemeral = sums[0].ephemeral;
    let error = repair.recover(&incoming, &splits, &copied, rng).unwrap_err();
    assert_eq!(error, blamed(2, Fault::EphemeralProof));
    assert!(repair.recover(&incoming, &splits, &sums, rng).unwrap().is_ok());
}

#[test]
fn a_bundle_opens_only_with_the_recipients_key() {
    let rng = &mut rng(10);
    let cohort = Cohort::with_secrets(4, 2, 1, rng);
    let recipient = EncryptionSecret::random(rng);
    let other = EncryptionSecret::random(rng);
    let release = |key: &EncryptionSecret| {
        Release::new(scope(Operation::Release, 1), ids(1)[0], &cohort.publics[0], key.public()).unwrap()
    };
    let bundle: Vec<_> =
        (1..=4).map(|seat| release(&recipient).contribute(cohort.share(seat, 0), rng).unwrap()).collect();
    assert!(matches!(release(&recipient).open_bundle(&bundle, &other, rng), Err(Error::InvalidKey)));
    let opened = release(&other).open_bundle(&bundle, &other, rng).unwrap();
    assert!(opened.secret.is_none());
    assert_eq!(opened.complaints.len(), 4);
    // The wrong recipient's evidence convinces nobody who knows the right one.
    for (contribution, (_, opening)) in bundle.iter().zip(&opened.complaints) {
        assert_eq!(release(&recipient).judge(contribution, opening), Err(Error::InvalidComplaint));
    }
}

#[test]
fn a_derived_part_holds_for_one_point_and_one_seat() {
    let rng = &mut rng(11);
    let cohort = Cohort::with_secrets(4, 2, 1, rng);
    let (base, other) = (Point::base(&Scalar::from(5u8)), Point::base(&Scalar::from(6u8)));
    let new = |base| Derivation::new(scope(Operation::Derive, 1), ids(1)[0], &cohort.publics[0], base);
    let part = new(base).unwrap().part(cohort.share(1, 0), rng).unwrap();
    assert_eq!(new(base).unwrap().check(&part), Ok(()));
    assert_eq!(new(other).unwrap().check(&part), Err(Fault::ValueProof));
    for seat in [0, 2, 5] {
        assert!(new(base).unwrap().check(&crate::derive::Part { seat, ..part }).is_err());
    }
    // The same part twice is one part.
    assert!(matches!(new(base).unwrap().combine(&[part, part]), Err(Error::NotEnough { have: 1, .. })));
    assert!(matches!(new(Point::base(&Scalar::ZERO)), Err(Error::InvalidKey)));
}

#[test]
fn bad_inputs_are_refused() {
    let rng = &mut rng(12);
    for (n, t) in [(4, 0), (4, 1), (4, 5), (0, 0), (256, 4)] {
        assert_eq!(Params::new(n, t), Err(Error::InvalidParams));
    }
    let cohort = Cohort::new(4, 2, rng);
    let recipients = cohort.recipients.clone();
    let mut keys: Vec<_> = cohort.keys.iter().map(EncryptionSecret::public).collect();
    keys[2] = Point::base(&Scalar::ZERO);
    assert!(matches!(Recipients::new(cohort.params, keys), Err(Error::InvalidKey)));
    for secrets in [vec![], vec![[1; 32], [1; 32]]] {
        assert!(matches!(Round::new(scope(Operation::Dkg, 1), secrets, recipients.clone()), Err(Error::InvalidBatch)));
    }
    let round = cohort.round(Operation::Dkg, 1, 1);
    for seat in [0, 5] {
        assert_eq!(dkg::deal(&round, seat, rng).unwrap_err(), Error::InvalidSeat);
    }
}

/// Decoding is where a threshold of 1, which hands every warden the secret, would slip in.
#[test]
fn cohort_parameters_are_checked_when_decoded() {
    let params = Params::new(16, 11).unwrap();
    assert_eq!(Params::try_from_slice(&borsh::to_vec(&params).unwrap()).unwrap(), params);
    for (n, t) in [(4u16, 0u16), (4, 1), (4, 5), (0, 0), (256, 4)] {
        assert!(Params::try_from_slice(&borsh::to_vec(&(n, t)).unwrap()).is_err());
    }
}

#[test]
fn qualified_deals_count_only_in_their_own_round() {
    let rng = &mut rng(14);
    let cohort = Cohort::with_secrets(4, 2, 2, rng);
    let qualify = |round: &Round, rng: &mut _| {
        let deals: Vec<_> = (1..=4).map(|seat| dkg::deal(round, seat, rng).unwrap()).collect();
        dkg::qualify(round, &deals, &[]).unwrap()
    };
    let one = cohort.round(Operation::Dkg, 1, 1);
    let two = cohort.round(Operation::Dkg, 1, 2);
    let qualified = qualify(&one, rng);
    assert!(dkg::public_packages(&one, &qualified).is_ok());
    assert_eq!(dkg::public_packages(&two, &qualified).unwrap_err(), Error::InvalidBatch);
    assert_eq!(two.complaints(&qualified, 1, cohort.key(1), rng).unwrap_err(), Error::InvalidBatch);

    // A reshare's deals add up to the secret itself: in a refresh they would double it.
    let reshared = Round::new(scope(Operation::Reshare, 1), ids(2), cohort.recipients.clone()).unwrap();
    let reshare = Reshare::new(&reshared, &cohort.publics, vec![1, 2]).unwrap();
    let deals: Vec<_> = (0..2).map(|i| reshare.deal(&cohort.shares[i], rng).unwrap()).collect();
    let qualified = reshare.qualify(&deals, &[]).unwrap();
    let refreshed = cohort.round(Operation::Refresh, 1, 2);
    let error = refresh::public_packages(&refreshed, &qualified, &cohort.publics).unwrap_err();
    assert_eq!(error, Error::InvalidBatch);
    let error = refresh::public_packages(&reshared, &qualified, &cohort.publics).unwrap_err();
    assert_eq!(error, Error::WrongOperation);
}

#[test]
fn no_warden_gets_two_shares() {
    let rng = &mut rng(15);
    let cohort = Cohort::with_secrets(5, 3, 1, rng);
    let mut keys: Vec<_> = cohort.keys.iter().map(EncryptionSecret::public).collect();
    for seat in 1..=5 {
        let repair =
            Repair::new(COHORT, 1, ids(1), &cohort.publics, &cohort.recipients, 5, vec![1, 2, 3], keys[seat - 1]);
        assert!(matches!(repair, Err(Error::InvalidKey)));
    }
    keys[3] = keys[0];
    assert!(matches!(Recipients::new(cohort.params, keys), Err(Error::InvalidKey)));
}

#[test]
fn too_few_public_shares_do_not_interpolate() {
    let rng = &mut rng(16);
    let cohort = Cohort::with_secrets(5, 3, 1, rng);
    let interpolate = |seats: &[u16]| crate::interpolate_public(&cohort.publics[0], seats);
    for seats in [&[][..], &[1, 2]] {
        assert!(matches!(interpolate(seats), Err(Error::NotEnough { needed: 3, .. })));
    }
    for seats in [&[5, 1, 2][..], &[1, 2, 3, 4, 5]] {
        assert_eq!(interpolate(seats).unwrap(), cohort.public_keys()[0]);
    }
    assert_eq!(interpolate(&[1, 2, 2]), Err(Error::InvalidSeat));
}

/// A warden whose stored share is damaged finds out before it sends something it would be slashed for.
#[test]
fn a_damaged_share_is_not_sent() {
    let rng = &mut rng(17);
    let cohort = Cohort::with_secrets(4, 2, 1, rng);
    let good = cohort.share(1, 0);
    let damaged = crate::KeyPackage::new(
        *good.identifier(),
        frost_core::keys::SigningShare::new(Scalar::ONE),
        *good.verifying_share(),
        *good.verifying_key(),
        *good.min_signers(),
    );
    let public = &cohort.publics[0];
    let to = EncryptionSecret::random(rng).public();
    let release = Release::new(scope(Operation::Release, 1), ids(1)[0], public, to).unwrap();
    assert_eq!(release.contribute(&damaged, rng).unwrap_err(), Error::Inconsistent);
    let derivation = Derivation::new(scope(Operation::Derive, 1), ids(1)[0], public, to).unwrap();
    assert_eq!(derivation.part(&damaged, rng).unwrap_err(), Error::Inconsistent);
}

#[test]
fn only_canonical_prime_order_encodings_decode() {
    let point = Point::base(&Scalar::from(42u8));
    assert_eq!(Point::try_from_slice(point.as_bytes()).unwrap(), point);
    for torsion in &EIGHT_TORSION[1..] {
        assert!(Point::from_bytes(torsion.compress().to_bytes()).is_none());
        assert!(Point::from_bytes((point.element() + torsion).compress().to_bytes()).is_none());
    }
    // Through an eighth, small-order parts vanish instead.
    assert_eq!(Point::from_eighth(point.eighth()), Some(point));
    let eighth = Point::from_bytes(point.eighth()).unwrap();
    for torsion in &EIGHT_TORSION {
        assert_eq!(Point::from_eighth((eighth.element() + torsion).compress().to_bytes()), Some(point));
        assert!(Point::from_eighth(torsion.compress().to_bytes()).unwrap().is_identity());
    }
    // The identity with y = p + 1.
    let mut identity = [0xff; 32];
    identity[0] = 0xee;
    identity[31] = 0x7f;
    assert!(Point::from_bytes(identity).is_none());
    // The group order, which is zero once reduced.
    let mut order = (Scalar::ZERO - Scalar::ONE).to_bytes();
    order[0] += 1;
    assert!(WireScalar::try_from_slice(&order).is_err());
    assert!(EncryptionSecret::from_bytes([0; 32]).is_none());
}

/// Delivery takes messages up to 150 KiB.
#[test]
fn a_full_batch_fits_one_message() {
    let rng = &mut rng(13);
    let cohort = Cohort::new(32, 22, rng);
    let round = cohort.round(Operation::Dkg, 1, 64);
    let deal = dkg::deal(&round, 1, rng).unwrap();
    let bytes = borsh::to_vec(&deal).unwrap();
    assert!(bytes.len() <= 150 * 1024, "{} bytes", bytes.len());
    assert_eq!(crate::Deal::try_from_slice(&bytes).unwrap(), deal);
}

/// Only the shares asked about, all of them and as they are now, answer a question, and only that question.
#[test]
fn a_possession_answer_needs_every_share() {
    let rng = &mut rng(20);
    let mut cohort = Cohort::with_secrets(4, 2, 3, rng);
    let question = [1; 32];
    let shares = |cohort: &Cohort, seat, items: &[usize]| -> Vec<_> {
        items.iter().map(|&item| (ids(3)[item], cohort.share(seat, item).clone())).collect()
    };
    let publics = |cohort: &Cohort, items: &[usize]| -> Vec<_> {
        let public = |item: usize| crate::group::public_share(&cohort.publics[item], 1).unwrap();
        items.iter().map(|&item| (ids(3)[item], public(item))).collect()
    };
    let mut prove = |question: &[u8; 32], shares: Vec<(crate::SecretId, crate::KeyPackage)>| {
        let shares: Vec<_> = shares.iter().map(|(id, share)| (*id, share)).collect();
        possession::prove(question, &shares, rng)
    };
    let all = publics(&cohort, &[0, 1, 2]);
    let good = prove(&question, shares(&cohort, 1, &[0, 1, 2]));
    assert!(possession::verify(&question, &all, &good));
    assert!(!possession::verify(&[2; 32], &all, &good));
    assert!(!possession::verify(&question, &publics(&cohort, &[0, 1]), &good));
    assert!(!possession::verify(&question, &all, &prove(&question, shares(&cohort, 1, &[0, 1]))), "a share short");
    assert!(!possession::verify(&question, &all, &prove(&question, shares(&cohort, 2, &[0, 1, 2]))), "another seat's");
    let mut mixed = shares(&cohort, 1, &[0, 1, 2]);
    mixed[2].1 = cohort.share(1, 0).clone();
    assert!(!possession::verify(&question, &all, &prove(&question, mixed)), "one share for another");
    // No secrets: the sum is the identity, whose private part everyone knows.
    let empty = prove(&question, vec![]);
    assert!(!possession::verify(&question, &[], &empty));

    let old = shares(&cohort, 1, &[0, 1, 2]);
    cohort.refresh(1, &[1, 2, 3], &mut super::rng(21));
    let now = publics(&cohort, &[0, 1, 2]);
    assert!(!possession::verify(&question, &now, &prove(&question, old)), "shares from before a refresh");
    assert!(possession::verify(&question, &now, &prove(&question, shares(&cohort, 1, &[0, 1, 2]))));
}
