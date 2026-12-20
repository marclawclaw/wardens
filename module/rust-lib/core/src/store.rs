//! The program's state, as records that are loaded one by one.
//!
//! Each record lives in a LEZ account of its own, and an account can only read itself. So a message carries the records
//! it needs, the program runs on those, and each record then checks that it holds what the message said. A run that
//! asks for a record it was not given fails with [`Error::NotLoaded`]; a client runs the message first with
//! [`dry_run`], which fetches records until nothing is missing.
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};

use crate::program::Error;
use crate::AccountId;

/// A record's kind, then its id.
pub type Key = Vec<u8>;

pub trait Record: BorshSerialize + BorshDeserialize {
    const TAG: u8;
    type Id: BorshSerialize;
}

pub fn key<R: Record>(id: &R::Id) -> Key {
    let mut key = alloc::vec![R::TAG];
    id.serialize(&mut key).expect("writing to memory");
    key
}

/// The bond asset moved by a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payment {
    /// Into the program's escrow. The account must have signed for it.
    In { from: AccountId, amount: u128 },
    /// From the escrow.
    Out { to: AccountId, amount: u128 },
}

/// A list that a record holds, to which accounts are added, and from which they are taken, without anyone saying what it
/// held. So a message that does that does not fail because of another that did.
#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct List(pub Vec<AccountId>);

/// The most that fit in a list.
pub const MAX_LISTED: usize = 2048;

/// A change to a [`List`].
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Change {
    pub key: Key,
    pub account: AccountId,
    /// Adds the account, or else takes it out. If that is so already, nothing happens.
    pub add: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Store {
    loaded: BTreeMap<Key, Option<Vec<u8>>>,
    written: BTreeMap<Key, Vec<u8>>,
    payments: Vec<Payment>,
    changes: Vec<Change>,
}

impl Store {
    /// The records a message carries, `None` for one that does not exist.
    pub fn new(records: impl IntoIterator<Item = (Key, Option<Vec<u8>>)>) -> Self {
        Self { loaded: records.into_iter().collect(), ..Self::default() }
    }

    pub fn find<R: Record>(&self, id: &R::Id) -> Result<Option<R>, Error> {
        let key = key::<R>(id);
        let bytes = match self.written.get(&key) {
            Some(bytes) => Some(bytes),
            None => self.loaded.get(&key).ok_or(Error::NotLoaded(key))?.as_ref(),
        };
        bytes.map(|bytes| R::try_from_slice(bytes).map_err(|_| Error::Corrupt)).transpose()
    }

    pub fn get<R: Record>(&self, id: &R::Id) -> Result<R, Error> {
        self.find(id)?.ok_or(Error::NotFound)
    }

    pub fn put<R: Record>(&mut self, id: &R::Id, record: &R) -> Result<(), Error> {
        let key = key::<R>(id);
        // Whoever holds the record must be told what it held.
        if !self.loaded.contains_key(&key) {
            return Err(Error::NotLoaded(key));
        }
        self.written.insert(key, borsh::to_vec(record).expect("writing to memory"));
        Ok(())
    }

    /// Writes a record that must not exist yet.
    pub fn create<R: Record>(&mut self, id: &R::Id, record: &R) -> Result<(), Error> {
        if self.find::<R>(id)?.is_some() {
            return Err(Error::Exists);
        }
        self.put(id, record)
    }

    pub fn pay(&mut self, payment: Payment) {
        let (Payment::In { amount, .. } | Payment::Out { amount, .. }) = payment;
        if amount > 0 {
            self.payments.push(payment);
        }
    }

    /// Adds an account to a list, or takes it out.
    pub fn list(&mut self, key: Key, account: AccountId, add: bool) {
        self.changes.push(Change { key, account, add });
    }

    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    pub fn payments(&self) -> &[Payment] {
        &self.payments
    }

    /// The records carried, in key order.
    pub fn loaded(&self) -> &BTreeMap<Key, Option<Vec<u8>>> {
        &self.loaded
    }

    /// The records written, in key order.
    pub fn written(&self) -> &BTreeMap<Key, Vec<u8>> {
        &self.written
    }
}

/// Runs `f`, fetching the records it asks for. Returns its result and the store it left, whose [`Store::loaded`] are the
/// records the message must carry. The outer error is `fetch`'s.
pub fn dry_run<T, E>(
    mut fetch: impl FnMut(&Key) -> Result<Option<Vec<u8>>, E>,
    mut f: impl FnMut(&mut Store) -> Result<T, Error>,
) -> Result<(Result<T, Error>, Store), E> {
    let mut loaded = BTreeMap::new();
    loop {
        let mut store = Store { loaded, ..Store::default() };
        match f(&mut store) {
            Err(Error::NotLoaded(key)) if !store.loaded.contains_key(&key) => {
                let record = fetch(&key)?;
                loaded = store.loaded;
                loaded.insert(key, record);
            }
            result => return Ok((result, store)),
        }
    }
}
