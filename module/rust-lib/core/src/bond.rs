//! Wardens' registrations, their bonds, and their places in the pool.
//!
//! A registered warden is in the pool while its bond is enough for a seat, so every change to a bond changes the pool in
//! the same step. Seats take their bond with them: what a [`Registration`] holds is only what no seat has.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::{share_key, Point, Schnorr};

use crate::formation::check_unfrozen;
use crate::pool::{Leaf, Node, Pool, Proof};
use crate::program::{Caller, Config, Error, Head};
use crate::store::{Payment, Record, Store};
use crate::AccountId;

/// A registered warden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Registration {
    /// The key that shares are encrypted to, a point of the prime-order subgroup.
    pub share_key: [u8; 32],
    /// What it put up and no seat holds, what it is about to take back included.
    pub bond: u128,
    pub unbonding: Option<Unbonding>,
    /// It was away when it was needed, and is in no draw until it says that it is back.
    pub away: bool,
    pub place: Option<Place>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Unbonding {
    pub amount: u128,
    /// When it can be collected.
    pub ready: u64,
}

/// A warden's slot in the pool and the stake there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Place {
    pub slot: u16,
    pub stake: u128,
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

/// The last warden to take a slot of the pool. It is still there if its [`Registration::place`] says so.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SlotOwner(pub AccountId);

impl Record for SlotOwner {
    const TAG: u8 = 14;
    type Id = u16;
}

/// The root of the pool as it is now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct PoolRoot(pub Node);

impl Record for PoolRoot {
    const TAG: u8 = 11;
    type Id = ();
}

impl Registration {
    /// What the warden is drawn by: nothing if it is away, or could not pay for a seat and then a fine.
    pub fn stake(&self, config: &Config) -> u128 {
        let stake = self.bond.saturating_sub(self.unbonding.map_or(0, |unbonding| unbonding.amount));
        if self.away || stake < config.least_stake() {
            0
        } else {
            stake
        }
    }

    /// The warden was away when it was needed. Returns the fine it pays.
    pub(crate) fn leave(&mut self, config: &Config) -> u128 {
        self.leave_with(config, 0)
    }

    /// The same while a draw may count on the warden: the fine leaves it a seat's bond.
    pub(crate) fn leave_before_draw(&mut self, config: &Config) -> u128 {
        let unbonding = self.unbonding.map_or(0, |unbonding| unbonding.amount);
        self.leave_with(config, config.seat_bond.saturating_add(unbonding))
    }

    fn leave_with(&mut self, config: &Config, untouched: u128) -> u128 {
        let fine = config.fine.min(self.bond.saturating_sub(untouched));
        self.bond -= fine;
        self.away = true;
        fine
    }

    /// For clients: the proof that moves this warden, as it is after an instruction, to its place in `pool`, which it
    /// also changes.
    pub fn proof(&self, config: &Config, account: &AccountId, pool: &mut Pool) -> Result<Proof, Error> {
        let slot = match self.place {
            Some(place) => place.slot,
            None => pool.vacant().ok_or(Error::Full)?,
        };
        let (_, mut proofs) = pool.prove(&[slot]).map_err(|_| Error::Invalid)?;
        let stake = self.stake(config);
        pool.set(slot, (stake > 0).then_some(Leaf { warden: *account, stake }));
        Ok(proofs.remove(0))
    }
}

/// Makes the pool hold what `registration` has at stake. `proof` is for the warden's slot or, if it has none, for one
/// that is empty, up to the first that never had a warden. Where the stake is the same, the proof is not looked at. The
/// caller stores `head`.
pub(crate) fn place(
    store: &mut Store,
    head: &mut Head,
    account: &AccountId,
    registration: &mut Registration,
    proof: &Proof,
) -> Result<(), Error> {
    let stake = registration.stake(&head.config);
    if registration.place.map_or(0, |place| place.stake) == stake {
        return Ok(());
    }
    match registration.place {
        Some(place) if place.slot == proof.slot => {}
        // Wardens read the slots one after another to know the pool, so there are no gaps.
        None if proof.leaf.is_none() && u32::from(proof.slot) <= head.slots => {
            head.slots = head.slots.max(u32::from(proof.slot) + 1);
            store.put(&proof.slot, &SlotOwner(*account))?;
        }
        _ => return Err(Error::WrongPlace),
    }
    let root = store.get::<PoolRoot>(&())?.0;
    let leaf = (stake > 0).then_some(Leaf { warden: *account, stake });
    store.put(&(), &PoolRoot(proof.replace(&root, leaf).map_err(|_| Error::WrongPlace)?))?;
    registration.place = leaf.map(|leaf| Place { slot: proof.slot, stake: leaf.stake });
    Ok(())
}

/// An account becomes a warden. `key` is its share key as [`Point::eighth`] gives it, and `possession` comes from
/// [`share_key::prove`] for this account and the program's.
pub fn register(
    store: &mut Store,
    caller: Caller,
    now: u64,
    key: [u8; 32],
    possession: &Schnorr,
    bond: u128,
    proof: &Proof,
) -> Result<(), Error> {
    let account = caller.account()?;
    let mut head: Head = store.get(&())?;
    let config = &head.config;
    check_unfrozen(store, config, now)?;
    if bond < config.least_stake() {
        return Err(Error::Bond);
    }
    let key = Point::from_eighth(key).ok_or(Error::Invalid)?;
    if !share_key::verify(&[&config.program, &account], &key, possession) {
        return Err(Error::Invalid);
    }
    let mut registration = Registration { share_key: *key.as_bytes(), bond, unbonding: None, away: false, place: None };
    if store.find::<Registration>(&account)?.is_some() {
        return Err(Error::Exists);
    }
    place(store, &mut head, &account, &mut registration, proof)?;
    store.put(&(), &head)?;
    store.create(&account, &registration)?;
    // It stays after the warden leaves: shares encrypted to the key may still be around.
    store.create(key.as_bytes(), &KeyOwner(account))?;
    store.pay(Payment::In { from: account, amount: bond });
    Ok(())
}

/// Changes the caller's registration, and the pool with it.
fn update<T>(
    store: &mut Store,
    caller: Caller,
    now: u64,
    proof: &Proof,
    change: impl FnOnce(&Config, &mut Registration) -> Result<T, Error>,
) -> Result<T, Error> {
    let account = caller.account()?;
    let mut head: Head = store.get(&())?;
    check_unfrozen(store, &head.config, now)?;
    let mut registration: Registration = store.get(&account)?;
    let result = change(&head.config, &mut registration)?;
    place(store, &mut head, &account, &mut registration, proof)?;
    store.put(&(), &head)?;
    store.put(&account, &registration)?;
    Ok(result)
}

pub fn add(store: &mut Store, caller: Caller, now: u64, amount: u128, proof: &Proof) -> Result<(), Error> {
    let from = caller.account()?;
    update(store, caller, now, proof, |_, registration| {
        if amount == 0 {
            return Err(Error::Invalid);
        }
        registration.bond = registration.bond.checked_add(amount).ok_or(Error::Invalid)?;
        Ok(())
    })?;
    store.pay(Payment::In { from, amount });
    Ok(())
}

/// A warden asks for some of its bond back. It leaves the pool at once, but stays here until every draw from a pool it
/// was already in is made: who could take it at once could avoid a draw it has seen the beacon of.
pub fn unbond(store: &mut Store, caller: Caller, now: u64, amount: u128, proof: &Proof) -> Result<(), Error> {
    update(store, caller, now, proof, |config, registration| {
        if registration.unbonding.is_some() {
            return Err(Error::Exists);
        }
        if amount == 0 || amount > registration.bond {
            return Err(Error::Bond);
        }
        registration.unbonding = Some(Unbonding { amount, ready: now.saturating_add(config.unbonding_time) });
        Ok(())
    })
}

/// A warden that was away is back.
pub fn rejoin(store: &mut Store, caller: Caller, now: u64, proof: &Proof) -> Result<(), Error> {
    update(store, caller, now, proof, |_, registration| {
        if !registration.away {
            return Err(Error::WrongState);
        }
        registration.away = false;
        Ok(())
    })
}

/// Pays out what a warden asked for, less what a seat or a fine took since. The pool already does without it.
pub fn collect(store: &mut Store, caller: Caller, now: u64) -> Result<(), Error> {
    let account = caller.account()?;
    let config = store.get::<Head>(&())?.config;
    check_unfrozen(store, &config, now)?;
    let mut registration: Registration = store.get(&account)?;
    let unbonding = registration.unbonding.take().ok_or(Error::NotFound)?;
    if now < unbonding.ready {
        return Err(Error::WrongState);
    }
    let amount = unbonding.amount.min(registration.bond);
    registration.bond -= amount;
    store.put(&account, &registration)?;
    store.pay(Payment::Out { to: account, amount });
    Ok(())
}

/// For clients: the pool as the records have it.
pub fn pool(store: &Store) -> Result<Pool, Error> {
    let mut slots = Vec::new();
    for slot in 0..store.get::<Head>(&())?.slots {
        let slot = slot as u16;
        let SlotOwner(warden) = store.get(&slot)?;
        let place = store.get::<Registration>(&warden)?.place.filter(|place| place.slot == slot);
        slots.push(place.map(|place| Leaf { warden, stake: place.stake }));
    }
    Ok(Pool::new(slots))
}

#[cfg(test)]
mod tests;
