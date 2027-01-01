//! Runs each check once and reports its cycles.
use auction::{Auctions, Command, Stage, MAX_BIDS};
use borsh::BorshDeserialize;
use curve25519_dalek::edwards::CompressedEdwardsY;
use risc0_zkvm::guest::env;
use sha2::{Digest as _, Sha256};
use wardens_core::anchor::{self, Challenge};
use wardens_core::message::run_list;
use wardens_core::program::{Caller, Error};
use wardens_core::store::{Change, List, Store, MAX_LISTED};
use wardens_threshold::derive::{Derivation, Part};
use wardens_threshold::release::{Contribution, Release};
use wardens_threshold::{interpolate_public, Opening, Operation, Point, PublicKeyPackage, Verdict};

include!("../../../vectors.rs");

fn measure<T>(report: &mut Vec<(String, u64)>, name: &str, f: impl FnOnce() -> T) -> T {
    let start = env::cycle_count();
    let out = f();
    report.push((name.into(), env::cycle_count() - start));
    out
}

/// Accounts that differ only at the end.
fn account(i: u32) -> [u8; 32] {
    let mut account = [0; 32];
    account[28..].copy_from_slice(&i.to_be_bytes());
    account
}

fn main() {
    let input: Vec<u8> = env::read();
    let input = Vectors::try_from_slice(&input).unwrap();
    let mut report = Vec::new();
    let r = &mut report;

    let point = *input.base.as_bytes();
    measure(r, "decode a point", || Point::from_bytes(point).unwrap());
    measure(r, "the same without the prime-order check", || {
        assert_eq!(CompressedEdwardsY(point).decompress().unwrap().compress().to_bytes(), point);
    });
    measure(r, "the same, given Q with 8Q the point", || {
        let eighth = CompressedEdwardsY(input.eighth).decompress().unwrap();
        assert_eq!(eighth.mul_by_cofactor().compress().to_bytes(), point);
    });
    let public = measure(r, "decode a secret's public data (P and n shares)", || {
        PublicKeyPackage::deserialize(&input.public).unwrap()
    });
    let release = Release::new(scope(Operation::Release), SECRET, &public, input.recipient).unwrap();
    let contribution =
        measure(r, "decode a contribution", || Contribution::try_from_slice(&input.contribution).unwrap());
    measure(r, "check a contribution", || release.check(&contribution).unwrap());
    let wrong = Contribution::try_from_slice(&input.wrong).unwrap();
    let opening = Opening::try_from_slice(&input.opening).unwrap();
    let verdict = measure(r, "judge a release complaint", || release.judge(&wrong, &opening).unwrap());
    assert!(matches!(verdict, Verdict::Upheld(_)));

    let derivation = Derivation::new(scope(Operation::Derive), SECRET, &public, input.base).unwrap();
    let parts: Vec<_> = input.parts.iter().map(|part| Part::try_from_slice(part).unwrap()).collect();
    measure(r, "check a derived part", || derivation.check(&parts[0]).unwrap());
    measure(r, "combine t derived parts, checks included", || derivation.combine(&parts).unwrap());
    let seats: Vec<_> = parts.iter().map(|part| part.seat).collect();
    measure(r, "interpolate P from t public shares", || interpolate_public(&public, &seats).unwrap());
    let wardens = measure(r, "check a cohort's draw, decoding included", || {
        let proofs = Vec::<wardens_core::pool::Proof>::try_from_slice(&input.draw).unwrap();
        wardens_core::draw::verify(&input.pool, &BEACON, input.seats.into(), &proofs).unwrap()
    });
    assert_eq!(wardens.len(), usize::from(input.seats));
    for (name, challenge) in &input.challenges {
        let result = measure(r, &format!("challenge: {name}"), || {
            let challenge = Challenge::try_from_slice(challenge).unwrap();
            let mut store = Store::new(input.records.iter().cloned());
            anchor::challenge(&mut store, Caller::Account([0; 32]), 0, 0, 0, &challenge)
        });
        // The transcript is sound, so each does all its work in vain.
        assert_eq!(result, Err(Error::Unfounded), "{name}");
    }
    // The other end of the list, so that all of it is looked at and moved.
    let mut full = List((0..MAX_LISTED as u32).map(account).collect());
    let change = |i, add| Change { key: Vec::new(), account: account(i), add };
    let held = borsh::to_vec(&full).unwrap();
    let last = change(MAX_LISTED as u32 - 1, false);
    let written = measure(r, "take an account from a full list", || run_list(&held, &last).unwrap().unwrap());
    let first = measure(r, "the same, the first one", || run_list(&held, &change(0, false)).unwrap().unwrap());
    assert_eq!(first.len(), written.len());
    full.0.pop();
    assert_eq!(borsh::to_vec(&full).unwrap(), written);
    measure(r, "hash a full list", || Sha256::digest(&held));
    let settled = measure(r, "open an auction's bids, decoding included", || {
        let mut auctions = Auctions::try_from_slice(&input.auctions).unwrap();
        auctions.run(Command::try_from_slice(&input.settle).unwrap(), |_| false).unwrap();
        auctions
    });
    let Stage::Over { amounts, winner } = &settled.auctions[0].stage else { panic!("not settled") };
    assert_eq!((amounts.len(), *winner), (MAX_BIDS, Some(MAX_BIDS as u32 - 1)));
    env::commit(&report);
}
