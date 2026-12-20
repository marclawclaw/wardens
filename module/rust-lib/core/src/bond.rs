//! Wardens' registrations and bonds.
use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::{share_key, Point, Schnorr};

use crate::program::{Caller, Error, Head};
use crate::store::{Payment, Record, Store};
use crate::AccountId;

/// A registered warden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Registration {
    /// The key that shares are encrypted to, a point of the prime-order subgroup.
    pub share_key: [u8; 32],
    /// All it has put up and not taken back, what it is about to take back included.
    pub bond: u128,
    /// The seats it holds. Each keeps [`crate::program::Config::seat_bond`] of its bond.
    pub seats: u32,
    pub unbonding: Option<Unbonding>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Unbonding {
    pub amount: u128,
    /// When it can be collected.
    pub ready: u64,
}

impl Record for Registration {
    const TAG: u8 = 8;
    type Id = AccountId;
}

/// Who registered a share key. No two wardens may have the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct KeyOwner(pub AccountId);

impl Record for KeyOwner {
    const TAG: u8 = 9;
    type Id = [u8; 32];
}

impl Registration {
    /// What no seat keeps.
    fn free(&self, seat_bond: u128) -> Result<u128, Error> {
        let kept = seat_bond.checked_mul(self.seats.into()).ok_or(Error::Corrupt)?;
        Ok(self.bond.saturating_sub(kept))
    }

    /// What a draw made from now on may count on.
    pub fn stake(&self, seat_bond: u128) -> Result<u128, Error> {
        Ok(self.free(seat_bond)?.saturating_sub(self.unbonding.map_or(0, |unbonding| unbonding.amount)))
    }
}

/// An account becomes a warden. `key` is its share key as [`Point::eighth`] gives it, and `proof` comes from
/// [`share_key::prove`] for this account and the program's.
pub fn register(store: &mut Store, caller: Caller, key: [u8; 32], proof: &Schnorr, bond: u128) -> Result<(), Error> {
    let account = caller.account()?;
    let config = store.get::<Head>(&())?.config;
    if bond < config.seat_bond {
        return Err(Error::Bond);
    }
    let key = Point::from_eighth(key).ok_or(Error::Invalid)?;
    if !share_key::verify(&[&config.program, &account], &key, proof) {
        return Err(Error::Invalid);
    }
    let registration = Registration { share_key: *key.as_bytes(), bond, seats: 0, unbonding: None };
    store.create(&account, &registration)?;
    // It stays after the warden leaves: shares encrypted to the key may still be around.
    store.create(key.as_bytes(), &KeyOwner(account))?;
    store.pay(Payment::In { from: account, amount: bond });
    Ok(())
}

pub fn add(store: &mut Store, caller: Caller, amount: u128) -> Result<(), Error> {
    let account = caller.account()?;
    let mut registration: Registration = store.get(&account)?;
    if amount == 0 {
        return Err(Error::Invalid);
    }
    registration.bond = registration.bond.checked_add(amount).ok_or(Error::Invalid)?;
    store.put(&account, &registration)?;
    store.pay(Payment::In { from: account, amount });
    Ok(())
}

/// A warden asks for some of its bond back. It counts for no pool from now on, but stays until every draw from the pools
/// it was already in is made: who could take it at once could avoid a draw it has seen the beacon of.
pub fn unbond(store: &mut Store, caller: Caller, now: u64, amount: u128) -> Result<(), Error> {
    let account = caller.account()?;
    let config = store.get::<Head>(&())?.config;
    let mut registration: Registration = store.get(&account)?;
    if registration.unbonding.is_some() {
        return Err(Error::Exists);
    }
    if amount == 0 || amount > registration.free(config.seat_bond)? {
        return Err(Error::Bond);
    }
    registration.unbonding = Some(Unbonding { amount, ready: now.saturating_add(config.unbonding_time) });
    store.put(&account, &registration)
}

/// Pays out what a warden asked for, less what seats it got since keep.
pub fn collect(store: &mut Store, caller: Caller, now: u64) -> Result<(), Error> {
    let account = caller.account()?;
    let config = store.get::<Head>(&())?.config;
    let mut registration: Registration = store.get(&account)?;
    let unbonding = registration.unbonding.take().ok_or(Error::NotFound)?;
    if now < unbonding.ready {
        return Err(Error::WrongState);
    }
    let amount = unbonding.amount.min(registration.free(config.seat_bond)?);
    registration.bond -= amount;
    store.put(&account, &registration)?;
    if amount > 0 {
        store.pay(Payment::Out { to: account, amount });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::prelude::v1::*;
    use std::vec;

    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;
    use wardens_threshold::{EncryptionSecret, Params};

    use super::*;
    use crate::program::{initialize, Config};
    use crate::store::{dry_run, Key};

    const PROGRAM: AccountId = [9; 32];
    const ALICE: AccountId = [1; 32];
    const BOB: AccountId = [2; 32];

    /// Records, and what the escrow must hold.
    struct Chain(std::collections::BTreeMap<Key, Vec<u8>>, u128);

    impl Chain {
        fn new() -> Self {
            let mut chain = Chain(Default::default(), 0);
            let config = Config {
                program: PROGRAM,
                params: Params::new(3, 2).unwrap(),
                margin: 150,
                asset: crate::tokens::Asset::Native,
                seat_bond: 100,
                beacon_source: Caller::Account(ALICE),
                beacon_margin: 0,
                unbonding_time: 50,
                quorum: 2,
                run_time: 1,
                challenge_time: 1,
            };
            chain.run(|store| initialize(store, config.clone())).unwrap();
            chain
        }

        /// Returns the payments. The escrow always holds the sum of the bonds.
        fn run(&mut self, f: impl FnMut(&mut Store) -> Result<(), Error>) -> Result<Vec<Payment>, Error> {
            let fetch = |key: &Key| Ok::<_, std::convert::Infallible>(self.0.get(key).cloned());
            let (result, store) = dry_run(fetch, f).unwrap();
            result?;
            self.0.extend(store.written().clone());
            for payment in store.payments() {
                match payment {
                    Payment::In { amount, .. } => self.1 += amount,
                    Payment::Out { amount, .. } => self.1 -= amount,
                }
            }
            let bonds = self.0.iter().filter(|(key, _)| key[0] == Registration::TAG);
            let total: u128 = bonds.map(|(_, held)| Registration::try_from_slice(held).unwrap().bond).sum();
            assert_eq!(total, self.1);
            Ok(store.payments().to_vec())
        }

        fn register(&mut self, account: AccountId, key: &EncryptionSecret, bond: u128) -> Result<Vec<Payment>, Error> {
            let proof = share_key::prove(&[&PROGRAM, &account], key, &mut ChaCha20Rng::seed_from_u64(1));
            let key = key.public().eighth();
            self.run(|store| register(store, Caller::Account(account), key, &proof, bond))
        }

        fn registration(&self, account: &AccountId) -> Registration {
            Registration::try_from_slice(&self.0[&crate::store::key::<Registration>(account)]).unwrap()
        }

        /// Gives a warden seats, as a draw does.
        fn seat(&mut self, account: AccountId, seats: u32) {
            let registration = Registration { seats, ..self.registration(&account) };
            self.run(|store| store.find::<Registration>(&account).and(store.put(&account, &registration))).unwrap();
        }
    }

    fn key(seed: u8) -> EncryptionSecret {
        EncryptionSecret::from_bytes([seed; 32].map(|byte| byte & 0x0f)).unwrap()
    }

    #[test]
    fn a_warden_registers_once_with_a_key_of_its_own() {
        let mut chain = Chain::new();
        assert_eq!(chain.register(ALICE, &key(1), 99), Err(Error::Bond));
        assert_eq!(chain.register(ALICE, &key(1), 100), Ok(vec![Payment::In { from: ALICE, amount: 100 }]));
        assert_eq!(chain.registration(&ALICE).share_key, *key(1).public().as_bytes());
        assert_eq!(chain.register(ALICE, &key(2), 100), Err(Error::Exists));
        assert_eq!(chain.register(BOB, &key(1), 100), Err(Error::Exists));

        // Another's proof, for its key or for this program's key elsewhere.
        for owner in [[&PROGRAM, &ALICE], [&ALICE, &BOB]] {
            let proof = share_key::prove(&owner, &key(2), &mut ChaCha20Rng::seed_from_u64(1));
            let eighth = key(2).public().eighth();
            let result = chain.run(|store| register(store, Caller::Account(BOB), eighth, &proof, 100));
            assert_eq!(result, Err(Error::Invalid));
        }
        // The identity, whose private part everyone knows.
        let proof = share_key::prove(&[&PROGRAM, &BOB], &key(2), &mut ChaCha20Rng::seed_from_u64(1));
        let identity = core::array::from_fn(|i| u8::from(i == 0));
        let result = chain.run(|store| register(store, Caller::Account(BOB), identity, &proof, 100));
        assert_eq!(result, Err(Error::Invalid));

        let program = Caller::Program(ALICE);
        for result in [
            chain.run(|store| add(store, program, 1)),
            chain.run(|store| unbond(store, program, 0, 1)),
            chain.run(|store| collect(store, program, 0)),
        ] {
            assert_eq!(result, Err(Error::Forbidden));
        }
    }

    #[test]
    fn a_bond_comes_back_after_a_while() {
        let mut chain = Chain::new();
        let alice = Caller::Account(ALICE);
        chain.register(ALICE, &key(1), 250).unwrap();
        chain.run(|store| add(store, alice, 50)).unwrap();
        assert_eq!(chain.run(|store| add(store, alice, 0)), Err(Error::Invalid));
        assert_eq!(chain.run(|store| add(store, alice, u128::MAX)), Err(Error::Invalid));
        assert_eq!(chain.run(|store| collect(store, alice, 0)), Err(Error::NotFound));

        for amount in [0, 301] {
            assert_eq!(chain.run(|store| unbond(store, alice, 10, amount)), Err(Error::Bond));
        }
        assert_eq!(chain.run(|store| unbond(store, alice, 10, 300)), Ok(vec![]));
        assert_eq!(chain.registration(&ALICE).stake(100), Ok(0));
        assert_eq!(chain.run(|store| unbond(store, alice, 10, 1)), Err(Error::Exists));
        assert_eq!(chain.run(|store| collect(store, alice, 59)), Err(Error::WrongState));
        // A draw from a pool it was still in gave it a seat.
        chain.seat(ALICE, 1);
        let paid = chain.run(|store| collect(store, alice, 60));
        assert_eq!(paid, Ok(vec![Payment::Out { to: ALICE, amount: 200 }]));
        assert_eq!(chain.run(|store| collect(store, alice, 60)), Err(Error::NotFound));
        assert_eq!(chain.run(|store| unbond(store, alice, 60, 1)), Err(Error::Bond));
    }

    #[test]
    fn seats_keep_their_bond() {
        let mut chain = Chain::new();
        chain.register(ALICE, &key(1), 350).unwrap();
        for (seats, stake) in [(0, 350), (1, 250), (3, 50), (4, 0)] {
            chain.seat(ALICE, seats);
            assert_eq!(chain.registration(&ALICE).stake(100), Ok(stake));
            let alice = Caller::Account(ALICE);
            assert_eq!(chain.run(|store| unbond(store, alice, 0, stake + 1)), Err(Error::Bond));
        }
    }
}
