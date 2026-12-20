//! The messages of the `wardens` LEZ program.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::{Schnorr, Seat, SecretId};

use crate::anchor::{self, Challenge};
use crate::hash::hash;
use crate::pool::Proof;
use crate::program::{self, Caller, Capacities, Config, Error, Extension, Head, Request};
use crate::store::{self, Key, Payment, Store};
use crate::summons::{self, Answer, SummonsId};
use crate::tokens::Asset;
use crate::transcript::Anchor;
use crate::{bond, formation};

/// How far a block's time may be past a message's `now`, in milliseconds. A program cannot read the time, so it makes the
/// transaction valid only for blocks in `now..now + MAX_CLOCK_SKEW`.
pub const MAX_CLOCK_SKEW: u64 = 120_000;

/// A record as the sender found it, `None` if there is none.
pub type Claim = (Key, Option<Vec<u8>>);

#[allow(clippy::large_enum_variant)] // Handled one at a time.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Message {
    /// To the root, which holds [`Head`]. `claims` are the other records the instruction needs, in key order.
    Execute { caller: Caller, now: u64, instruction: Instruction, claims: Vec<Claim> },
    /// From the root to the account of a record: check that it holds `expect`, then store `write`, if any.
    Apply { key: Key, expect: Option<Vec<u8>>, write: Option<Vec<u8>> },
}

#[allow(clippy::large_enum_variant)] // A message holds one.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Instruction {
    /// Anyone may start a program that has not started. Check the configuration before using it.
    Initialize(Config),
    RegisterExtension(Extension),
    PostBeacon {
        entropy: [u8; 32],
        made_at: u64,
    },
    RequestSecret(Request),
    Assign {
        secret: SecretId,
        beacon: u64,
        snapshot: Capacities,
    },
    Reassign {
        secret: SecretId,
    },
    StartRun {
        cohort: u64,
        secrets: Vec<SecretId>,
    },
    Accept {
        cohort: u64,
        run: u64,
        anchor: Anchor,
    },
    Challenge {
        cohort: u64,
        run: u64,
        challenge: Challenge,
    },
    Expire {
        cohort: u64,
        run: u64,
    },
    Activate {
        cohort: u64,
        run: u64,
    },
    Register {
        key: [u8; 32],
        possession: Schnorr,
        bond: u128,
        proof: Proof,
    },
    AddBond {
        amount: u128,
        proof: Proof,
    },
    Unbond {
        amount: u128,
        proof: Proof,
    },
    CollectBond,
    Rejoin {
        proof: Proof,
    },
    StartDraw,
    PostDraw {
        beacon: u64,
        proofs: Vec<Proof>,
    },
    Ready {
        cohort: u64,
    },
    Form {
        proofs: Vec<Proof>,
    },
    Summon {
        cohort: u64,
        seat: Seat,
        secrets: Vec<SecretId>,
    },
    Answer {
        summons: SummonsId,
        answer: Option<Answer>,
    },
    LoseSeat {
        summons: SummonsId,
        proof: Proof,
    },
}

/// What an instruction gives back, for a client's dry run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Done,
    Id([u8; 32]),
    Number(u64),
    /// The cohort a secret went to, if one had room.
    Assigned(Option<u64>),
    Guilty(Vec<Seat>),
    /// Whether enough of the wardens drawn were here.
    Formed(bool),
}

pub fn execute(store: &mut Store, caller: Caller, now: u64, instruction: &Instruction) -> Result<Outcome, Error> {
    let done = |()| Outcome::Done;
    match instruction {
        Instruction::Initialize(config) => program::initialize(store, config.clone()).map(done),
        Instruction::RegisterExtension(extension) => program::register_extension(store, extension).map(Outcome::Id),
        Instruction::PostBeacon { entropy, made_at } => {
            program::post_beacon(store, caller, now, entropy, *made_at).map(Outcome::Number)
        }
        Instruction::RequestSecret(request) => program::request_secret(store, caller, now, request).map(Outcome::Id),
        Instruction::Assign { secret, beacon, snapshot } => {
            program::assign(store, now, secret, *beacon, snapshot).map(Outcome::Assigned)
        }
        Instruction::Reassign { secret } => program::reassign(store, now, secret).map(done),
        Instruction::StartRun { cohort, secrets } => {
            anchor::start_run(store, caller, now, *cohort, secrets).map(Outcome::Number)
        }
        Instruction::Accept { cohort, run, anchor } => {
            anchor::accept(store, caller, now, *cohort, *run, anchor).map(done)
        }
        Instruction::Challenge { cohort, run, challenge } => {
            anchor::challenge(store, caller, now, *cohort, *run, challenge).map(Outcome::Guilty)
        }
        Instruction::Expire { cohort, run } => anchor::expire(store, now, *cohort, *run).map(done),
        Instruction::Activate { cohort, run } => anchor::activate(store, now, *cohort, *run).map(done),
        Instruction::Register { key, possession, bond, proof } => {
            bond::register(store, caller, *key, possession, *bond, proof).map(done)
        }
        Instruction::AddBond { amount, proof } => bond::add(store, caller, *amount, proof).map(done),
        Instruction::Unbond { amount, proof } => bond::unbond(store, caller, now, *amount, proof).map(done),
        Instruction::CollectBond => bond::collect(store, caller, now).map(done),
        Instruction::Rejoin { proof } => bond::rejoin(store, caller, proof).map(done),
        Instruction::StartDraw => formation::start_draw(store, now).map(done),
        Instruction::PostDraw { beacon, proofs } => {
            formation::post_draw(store, now, *beacon, proofs).map(Outcome::Number)
        }
        Instruction::Ready { cohort } => formation::ready(store, caller, now, *cohort).map(done),
        Instruction::Form { proofs } => formation::form(store, now, proofs).map(Outcome::Formed),
        Instruction::Summon { cohort, seat, secrets } => {
            summons::summon(store, caller, now, *cohort, *seat, secrets).map(done)
        }
        Instruction::Answer { summons, answer } => {
            summons::answer(store, caller, now, summons, answer.as_ref()).map(done)
        }
        Instruction::LoseSeat { summons, proof } => summons::lose_seat(store, now, summons, proof).map(done),
    }
}

/// The key of the record that the root itself holds.
pub fn root_key() -> Key {
    store::key::<Head>(&())
}

/// The seed of the program's account that holds a record.
pub fn seed(key: &Key) -> [u8; 32] {
    hash("record", &[key])
}

/// What the root does after a run.
#[derive(Debug)]
pub struct Effects {
    /// The new [`Head`], if it changed.
    pub head: Option<Vec<u8>>,
    /// The [`Message::Apply`] for each claim.
    pub applies: Vec<Message>,
    /// To be made in [`Config::asset`].
    pub payments: Vec<Payment>,
    pub asset: Asset,
}

/// The root's part of [`Message::Execute`]: runs the instruction on the claims.
pub fn run_root(
    held: &[u8],
    caller: Caller,
    now: u64,
    instruction: &Instruction,
    claims: Vec<Claim>,
) -> Result<Effects, Error> {
    let root = root_key();
    // In order, so that none comes twice, and after the root's own, so that none stands in for it.
    let mut last = &root;
    for (key, _) in &claims {
        if key <= last {
            return Err(Error::Invalid);
        }
        last = key;
    }
    let own = (root.clone(), Some(held.to_vec()).filter(|held| !held.is_empty()));
    let mut store = Store::new(claims.into_iter().chain([own]));
    execute(&mut store, caller, now, instruction)?;
    let others = store.loaded().iter().filter(|(key, _)| **key != root);
    let apply = |(key, expect): (&Key, &Option<Vec<u8>>)| Message::Apply {
        key: key.clone(),
        expect: expect.clone(),
        write: store.written().get(key).cloned(),
    };
    let asset = store.get::<Head>(&())?.config.asset;
    Ok(Effects {
        head: store.written().get(&root).cloned(),
        applies: others.map(apply).collect(),
        payments: store.payments().to_vec(),
        asset,
    })
}

/// A record's part of [`Message::Apply`], once it knows that the root sent it. Returns what to store, if anything, or
/// `None` if it does not hold what was claimed.
pub fn run_record(held: &[u8], expect: Option<Vec<u8>>, write: Option<Vec<u8>>) -> Option<Option<Vec<u8>>> {
    (expect.as_deref().unwrap_or_default() == held).then_some(write)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::prelude::v1::*;
    use std::vec;

    use super::*;

    fn config() -> Config {
        Config { beacon_source: Caller::Account([1; 32]), ..crate::testing::config(3, 2) }
    }

    /// Sends a message as LEZ would, all or nothing.
    fn send(records: &mut BTreeMap<Key, Vec<u8>>, instruction: &Instruction, claims: Vec<Claim>) -> Result<(), Error> {
        let mut next = records.clone();
        let held = |key: &Key| records.get(key).cloned().unwrap_or_default();
        let Effects { head, applies, .. } =
            run_root(&held(&root_key()), Caller::Account([1; 32]), 0, instruction, claims)?;
        next.extend(head.map(|head| (root_key(), head)));
        for message in applies {
            let Message::Apply { key, expect, write } = message else { unreachable!() };
            let write = run_record(&held(&key), expect, write).ok_or(Error::Corrupt)?;
            next.extend(write.map(|write| (key, write)));
        }
        *records = next;
        Ok(())
    }

    #[test]
    fn a_message_runs_on_the_records_there_are() {
        let mut records = BTreeMap::new();
        let initialize = Instruction::Initialize(config());
        assert_eq!(send(&mut records, &initialize, vec![]), Err(Error::NotLoaded(store::key::<Capacities>(&()))));
        let claims: Vec<Claim> = [3, 10, 11].map(|tag| (vec![tag], None)).to_vec();
        send(&mut records, &initialize, claims.clone()).unwrap();
        // A lie about a record is found by the record.
        let held = records.clone();
        assert_eq!(send(&mut records, &initialize, claims), Err(Error::Exists));

        let post = Instruction::PostBeacon { entropy: [1; 32], made_at: 0 };
        let first = store::key::<program::Beacon>(&0);
        send(&mut records, &post, vec![(first.clone(), None)]).unwrap();
        assert_ne!(records, held);
        let held = records.clone();
        let second = store::key::<program::Beacon>(&1);
        let forged = borsh::to_vec(&program::Beacon { value: [0; 32], made_at: 0 }).unwrap();
        for lie in [None, Some(forged)] {
            let claims = vec![(first.clone(), lie), (second.clone(), None)];
            assert!(send(&mut records, &post, claims).is_err());
        }
        assert_eq!(records, held);
        send(&mut records, &post, vec![(first.clone(), held.get(&first).cloned()), (second.clone(), None)]).unwrap();
    }

    #[test]
    fn claims_come_once_and_not_for_the_root() {
        let records = BTreeMap::from([(
            root_key(),
            borsh::to_vec(&Head { config: config(), beacons: 0, requests: 0, cohorts: 0, kept: 0 }).unwrap(),
        )]);
        let post = Instruction::PostBeacon { entropy: [1; 32], made_at: 0 };
        let claim = |key: Key| (key, None);
        let beacon = store::key::<program::Beacon>(&0);
        let later = store::key::<program::Beacon>(&1);
        let wrong = [
            vec![claim(beacon.clone()), claim(beacon.clone())],
            vec![claim(later), claim(beacon.clone())],
            vec![(root_key(), records.get(&root_key()).cloned()), claim(beacon.clone())],
        ];
        for claims in wrong {
            assert_eq!(send(&mut records.clone(), &post, claims), Err(Error::Invalid));
        }
        assert_eq!(send(&mut records.clone(), &post, vec![claim(beacon)]), Ok(()));
    }
}
