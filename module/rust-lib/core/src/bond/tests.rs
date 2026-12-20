use std::prelude::v1::*;
use std::vec;

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;

use super::*;
use crate::testing::{self, account, signer, Chain, FINE, HOUR, LEAST};

const ALICE: u16 = 1;
const BOB: u16 = 2;

fn chain() -> Chain {
    Chain::new(testing::config(3, 2))
}

impl Chain {
    fn unbond(&mut self, i: u16, amount: u128) -> Result<(), Error> {
        let (now, proof) = (self.now, self.proof(i));
        self.run(|store| unbond(store, signer(i), now, amount, &proof))
    }

    fn add(&mut self, i: u16, amount: u128) -> Result<(), Error> {
        let (now, proof) = (self.now, self.proof(i));
        self.run(|store| add(store, signer(i), now, amount, &proof))
    }

    fn collect(&mut self, i: u16) -> Result<(), Error> {
        let now = self.now;
        self.run(|store| collect(store, signer(i), now))
    }

    fn rejoin(&mut self, i: u16) -> Result<(), Error> {
        let (now, proof) = (self.now, self.proof(i));
        self.run(|store| rejoin(store, signer(i), now, &proof))
    }

    fn stake(&self, i: u16) -> u128 {
        self.registration(i).stake(&self.config())
    }

    fn change(&mut self, i: u16, f: impl Fn(&mut Registration)) {
        let mut registration = self.registration(i);
        f(&mut registration);
        self.write(&account(i), &registration);
    }
}

#[test]
fn a_warden_registers_once_with_a_key_of_its_own() {
    let mut chain = chain();
    assert_eq!(chain.register(ALICE, LEAST - 1), Err(Error::Bond));
    chain.register(ALICE, LEAST).unwrap();
    assert_eq!(chain.paid, vec![Payment::In { from: account(ALICE), amount: LEAST }]);
    assert_eq!(chain.registration(ALICE).share_key, *testing::share_key(ALICE).public().as_bytes());
    assert_eq!(chain.register(ALICE, LEAST), Err(Error::Exists));

    let program = chain.config().program;
    let mut register_bob = |key: [u8; 32], owner: [&AccountId; 2], secret: u16| {
        let secret = testing::share_key(secret);
        let possession = share_key::prove(&owner, &secret, &mut ChaCha20Rng::seed_from_u64(1));
        let proof = chain.proof(BOB);
        chain.run(|store| register(store, signer(BOB), 0, key, &possession, LEAST, &proof))
    };
    let eighth = |i| testing::share_key(i).public().eighth();
    let (alice, bob) = (account(ALICE), account(BOB));
    assert_eq!(register_bob(eighth(ALICE), [&program, &bob], ALICE), Err(Error::Exists), "a key taken");
    // Another's proof, for its key or for this program's key elsewhere.
    assert_eq!(register_bob(eighth(BOB), [&program, &alice], BOB), Err(Error::Invalid));
    assert_eq!(register_bob(eighth(BOB), [&alice, &bob], BOB), Err(Error::Invalid));
    // The identity, whose private part everyone knows.
    let identity = core::array::from_fn(|i| u8::from(i == 0));
    assert_eq!(register_bob(identity, [&program, &bob], BOB), Err(Error::Invalid));
    assert_eq!(register_bob(eighth(BOB), [&program, &bob], BOB), Ok(()));
}

#[test]
fn a_programs_account_is_no_warden() {
    let mut chain = chain();
    chain.register(ALICE, LEAST).unwrap();
    let (program, proof) = (Caller::Program(account(ALICE)), chain.proof(ALICE));
    for result in [
        chain.run(|store| add(store, program, 0, 1, &proof)),
        chain.run(|store| unbond(store, program, 0, 1, &proof)),
        chain.run(|store| rejoin(store, program, 0, &proof)),
        chain.run(|store| collect(store, program, 0)),
    ] {
        assert_eq!(result, Err(Error::Forbidden));
    }
}

#[test]
fn a_bond_comes_back_after_a_while() {
    let mut chain = chain();
    chain.register(ALICE, 2 * LEAST).unwrap();
    chain.add(ALICE, 50).unwrap();
    let all = 2 * LEAST + 50;
    assert_eq!(chain.stake(ALICE), all);
    assert_eq!(chain.add(ALICE, 0), Err(Error::Invalid));
    assert_eq!(chain.add(ALICE, u128::MAX), Err(Error::Invalid));
    assert_eq!(chain.collect(ALICE), Err(Error::NotFound));

    for amount in [0, all + 1] {
        assert_eq!(chain.unbond(ALICE, amount), Err(Error::Bond));
    }
    chain.unbond(ALICE, all).unwrap();
    assert!(chain.paid.is_empty());
    assert_eq!((chain.stake(ALICE), chain.registration(ALICE).place), (0, None));
    assert_eq!(chain.unbond(ALICE, 1), Err(Error::Exists));
    chain.now += 20 * HOUR - 1;
    assert_eq!(chain.collect(ALICE), Err(Error::WrongState));
    chain.now += 1;
    // A draw from a pool it was still in took a seat's bond.
    let mut drawn = chain.clone();
    drawn.change(ALICE, |registration| registration.bond -= 1000);
    drawn.escrow -= 1000;
    drawn.collect(ALICE).unwrap();
    assert_eq!(drawn.paid, vec![Payment::Out { to: account(ALICE), amount: all - 1000 }]);

    chain.collect(ALICE).unwrap();
    assert_eq!(chain.paid, vec![Payment::Out { to: account(ALICE), amount: all }]);
    assert_eq!(chain.collect(ALICE), Err(Error::NotFound));
    assert_eq!(chain.unbond(ALICE, 1), Err(Error::Bond));
    chain.add(ALICE, LEAST).unwrap();
    assert_eq!(chain.stake(ALICE), LEAST);
}

/// Whoever is drawn can put up a seat's bond and pay the fine for not showing up.
#[test]
fn too_small_a_bond_is_not_in_the_pool() {
    let mut chain = chain();
    chain.register(ALICE, LEAST + 5).unwrap();
    chain.unbond(ALICE, 5).unwrap();
    assert_eq!(chain.stake(ALICE), LEAST);
    chain.now += 20 * HOUR;
    chain.collect(ALICE).unwrap();
    assert_eq!(chain.stake(ALICE), LEAST);
    chain.unbond(ALICE, 1).unwrap();
    assert_eq!((chain.stake(ALICE), chain.registration(ALICE).place), (0, None));
    chain.add(ALICE, 1).unwrap();
    assert_eq!(chain.stake(ALICE), LEAST);
}

#[test]
fn a_warden_that_was_away_says_when_it_is_back() {
    let mut chain = chain();
    chain.register(ALICE, 2 * LEAST).unwrap();
    assert_eq!(chain.rejoin(ALICE), Err(Error::WrongState));
    let (config, proof) = (chain.config(), chain.proof(ALICE));
    chain
        .run(|store| {
            let mut registration: Registration = store.get(&account(ALICE))?;
            let fine = registration.leave(&config);
            let mut head: Head = store.get(&())?;
            head.keep(fine);
            place(store, &mut head, &account(ALICE), &mut registration, &proof)?;
            store.put(&(), &head)?;
            store.put(&account(ALICE), &registration)
        })
        .unwrap();
    assert_eq!((chain.stake(ALICE), chain.registration(ALICE).bond), (0, 2 * LEAST - FINE));
    // More bond does not bring it back.
    chain.add(ALICE, 1).unwrap();
    assert_eq!(chain.stake(ALICE), 0);
    chain.rejoin(ALICE).unwrap();
    assert_eq!(chain.stake(ALICE), 2 * LEAST - FINE + 1);
}

/// Wardens know the pool from the slots' owners, so nobody can hide in a slot that they would not look at.
#[test]
fn the_pool_can_be_read_slot_by_slot() {
    let mut chain = chain();
    let take = |chain: &mut Chain, i: u16, slot: u16| {
        let proof = chain.pool().prove(&[slot]).unwrap().1.remove(0);
        let secret = testing::share_key(i);
        let owner = [&chain.config().program, &account(i)];
        let possession = share_key::prove(&owner, &secret, &mut ChaCha20Rng::seed_from_u64(1));
        let key = secret.public().eighth();
        chain.run(|store| register(store, signer(i), 0, key, &possession, LEAST, &proof))
    };
    for slot in [1, 2, u16::MAX] {
        assert_eq!(take(&mut chain, 1, slot), Err(Error::WrongPlace));
    }
    for i in 1..=3 {
        take(&mut chain, i, i - 1).unwrap();
    }
    assert_eq!(chain.read::<Head>(&()).slots, 3);
    // A slot that is free again goes to another, and the count stays.
    chain.unbond(2, 1).unwrap();
    assert_eq!(chain.pool().vacant(), Some(1));
    assert_eq!(take(&mut chain, 4, 4), Err(Error::WrongPlace));
    take(&mut chain, 4, 1).unwrap();
    assert_eq!(chain.read::<SlotOwner>(&1), SlotOwner(account(4)));
    take(&mut chain, 5, 3).unwrap();
    assert_eq!(chain.read::<Head>(&()).slots, 4);
    // The first one's old slot is no longer its own.
    chain.add(2, 1).unwrap();
    assert_eq!(chain.registration(2).place.unwrap().slot, 4);
}

#[test]
fn a_place_in_the_pool_is_the_wardens_own() {
    let mut chain = chain();
    for i in 1..=4 {
        chain.register(i, LEAST * u128::from(i)).unwrap();
    }
    let slots: Vec<_> = (1..=4).map(|i| chain.registration(i).place.unwrap().slot).collect();
    assert_eq!(slots, [0, 1, 2, 3]);
    // Another's place, an empty one, its own as it was, and its own with another stake.
    let stale = chain.proof(ALICE);
    chain.add(BOB, 1).unwrap();
    let empty = chain.pool().prove(&[9]).unwrap().1.remove(0);
    let mut lie = chain.proof(ALICE);
    lie.leaf.as_mut().unwrap().stake += 1;
    for proof in [chain.proof(BOB), empty, stale, lie] {
        assert_eq!(chain.run(|store| add(store, signer(ALICE), 0, 1, &proof)), Err(Error::WrongPlace));
    }
    // A new warden cannot take a place, wherever it says nobody is.
    let mut lie = chain.proof(BOB);
    for leaf in [lie.leaf, None] {
        lie.leaf = leaf;
        let key = testing::share_key(5);
        let rng = &mut ChaCha20Rng::seed_from_u64(1);
        let possession = share_key::prove(&[&chain.config().program, &account(5)], &key, rng);
        let key = key.public().eighth();
        let result = chain.run(|store| register(store, signer(5), 0, key, &possession, LEAST, &lie));
        assert_eq!(result, Err(Error::WrongPlace));
    }
    // One that leaves makes room.
    chain.unbond(BOB, LEAST).unwrap();
    assert!(chain.registration(BOB).place.is_some(), "it has enough left");
    let mut other = chain.clone();
    other.change(BOB, |registration| registration.unbonding = None);
    other.unbond(BOB, 2 * LEAST).unwrap();
    other.register(5, LEAST).unwrap();
    assert_eq!(other.registration(5).place.unwrap().slot, 1);
}
