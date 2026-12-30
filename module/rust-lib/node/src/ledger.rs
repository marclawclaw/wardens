//! The program's records on LEZ, and how an instruction gets there.
use std::collections::BTreeMap;

use borsh::BorshDeserialize;
use wardens_core::message::{execute, root_key, run_root, seed, Claim, Instruction, Message, Outcome};
use wardens_core::program::{Beacon, Caller, Config, Error, Head, MAX_CLOCK_SKEW};
use wardens_core::store::{dry_run, key, Key, List, Record, Store};
use wardens_core::tokens::{plan, Authority};
use wardens_core::AccountId;

use crate::Result;

/// LEZ, as far as one `wardens` program goes.
pub trait Ledger {
    /// What the account of a record holds, `None` if there is no such record.
    fn read(&self, key: &Key) -> Result<Option<Vec<u8>>>;
    /// Forgets what it may remember of earlier reads.
    fn refresh(&self) {}
    /// Sends a message to the program's root, signed by `account`, and waits until it is in a block.
    /// Returns whether it took effect. It does not if a record that it is about has changed since it was made.
    fn submit(&self, account: &AccountId, message: &Message) -> Result<bool>;
}

/// Typed reads.
pub struct Reader<'a>(pub &'a dyn Ledger);

impl Reader<'_> {
    pub fn find<R: Record + BorshDeserialize>(&self, id: &R::Id) -> Result<Option<R>> {
        let held = self.0.read(&key::<R>(id))?;
        held.map(|held| R::try_from_slice(&held).map_err(|_| format!("a record of kind {} does not decode", R::TAG)))
            .transpose()
    }

    pub fn get<R: Record + BorshDeserialize>(&self, id: &R::Id) -> Result<R> {
        self.find(id)?.ok_or_else(|| format!("there is no such record of kind {}", R::TAG))
    }

    pub fn list(&self, key: &Key) -> Result<Vec<AccountId>> {
        let held = self.0.read(key)?.unwrap_or_default();
        if held.is_empty() {
            return Ok(Vec::new());
        }
        Ok(List::try_from_slice(&held).map_err(|_| "a list does not decode")?.0)
    }

    /// Runs a function of the program's library on the records.
    pub fn run<T>(&self, f: impl FnMut(&mut Store) -> Result<T, Error>) -> Result<T> {
        dry_run(|key| self.0.read(key), f)?.0.map_err(|error| format!("{error:?}"))
    }

    /// The beacon value that decides what began to wait at `since`, if there is one yet.
    pub fn beacon_for(&self, head: &Head, since: u64) -> Result<Option<(u64, Beacon)>> {
        let after = since.saturating_add(head.config.beacon_margin).saturating_add(MAX_CLOCK_SKEW);
        // Their times never go back.
        let (mut low, mut high) = (0, head.beacons);
        while low < high {
            let middle = low + (high - low) / 2;
            if self.get::<Beacon>(&middle)?.made_at > after {
                high = middle;
            } else {
                low = middle + 1;
            }
        }
        (low < head.beacons).then(|| Ok((low, self.get(&low)?))).transpose()
    }
}

/// Why the program refuses something, in words for whoever asked for it.
fn reason(error: &Error) -> String {
    match error {
        Error::NotFound => "there is no such thing on LEZ",
        Error::Exists => "it is on LEZ already",
        Error::Forbidden => "this account may not do that",
        Error::Invalid => "what was sent does not fit what was asked for",
        Error::TooMuch => "the value at risk is more than any cohort could cover",
        Error::Full => "every cohort place is taken",
        Error::Bond => "the bond is too small, or not free",
        Error::Frozen => "a cohort is being drawn, and bonds do not change until that is over",
        Error::WrongState => "it is too early or too late for that",
        // The node's own doing, not the caller's.
        Error::NotLoaded(_)
        | Error::Corrupt
        | Error::WrongBeacon
        | Error::WrongDraw
        | Error::WrongPlace
        | Error::Unfounded => return format!("{error:?}"),
    }
    .into()
}

/// Runs an instruction here, and packs it with the records it needs. Refuses what the program would.
pub fn prepare(ledger: &dyn Ledger, caller: Caller, now: u64, instruction: Instruction) -> Result<(Outcome, Message)> {
    let (outcome, store) = dry_run(|key| ledger.read(key), |store| execute(store, caller, now, &instruction))?;
    let outcome = outcome.map_err(|error| format!("refused: {}", reason(&error)))?;
    let root = root_key();
    let claims: Vec<Claim> = store.loaded().iter().filter(|(key, _)| **key != root).map(own).collect();
    Ok((outcome, Message::Execute { caller, now, instruction, claims }))
}

fn own((key, held): (&Key, &Option<Vec<u8>>)) -> Claim {
    (key.clone(), held.clone())
}

/// An account's actor under a program, as a LEZ transaction declares it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Touched {
    pub account: AccountId,
    pub program: AccountId,
    pub signs: bool,
}

/// Every actor a message to the root makes LEZ touch, the root first. `head` is what the root holds, and `derive` gives
/// a program's account for a seed.
pub fn touched(
    program: &AccountId,
    head: &[u8],
    signer: &AccountId,
    message: &Message,
    derive: &dyn Fn(&AccountId, &[u8; 32]) -> AccountId,
) -> Result<Vec<Touched>> {
    let Message::Execute { caller, now, instruction, claims } = message else {
        return Err("only instructions go to the root".into());
    };
    let record = |key: &Key| derive(program, &seed(key));
    let effects = run_root(head, *caller, *now, instruction, claims.clone()).map_err(|error| format!("{error:?}"))?;
    let calls = plan(program, &effects.asset, &effects.payments, derive);
    let mut signs = BTreeMap::from([((*signer, *program), true)]);
    let mut order = vec![(record(&root_key()), *program), (*signer, *program)];
    order.extend(effects.records.iter().filter_map(Message::record).map(|key| (record(key), *program)));
    for call in &calls.calls {
        let actor = (call.to.account, call.to.program);
        order.push(actor);
        if call.authority == Authority::Signed {
            signs.insert(actor, true);
        }
    }
    order.extend(calls.reached.iter().map(|actor| (actor.account, actor.program)));
    let mut seen = std::collections::BTreeSet::new();
    order.retain(|actor| seen.insert(*actor));
    let touched = |(account, program)| Touched { account, program, signs: signs.contains_key(&(account, program)) };
    Ok(order.into_iter().map(touched).collect())
}

/// What a message to the root changes, as the record and what it holds afterwards. One of these on LEZ shows that the
/// message took effect, for whoever cannot see a transaction's receipt.
pub fn changes(head: &[u8], message: &Message) -> Result<Vec<(Key, Vec<u8>)>> {
    let Message::Execute { caller, now, instruction, claims } = message else {
        return Err("only instructions go to the root".into());
    };
    let effects = run_root(head, *caller, *now, instruction, claims.clone()).map_err(|error| format!("{error:?}"))?;
    let written = effects.records.into_iter().filter_map(|told| match told {
        Message::Apply { key, expect, write: Some(write) } if expect.as_ref() != Some(&write) => Some((key, write)),
        _ => None,
    });
    Ok(written.chain(effects.head.map(|head| (root_key(), head))).collect())
}

/// How long a secret may wait for its cohort to start making it.
pub(crate) fn in_time(config: &Config, since: u64, now: u64) -> bool {
    now < since.saturating_add(config.generation_time)
}
