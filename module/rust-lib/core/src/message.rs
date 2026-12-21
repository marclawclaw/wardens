//! The messages of the `wardens` LEZ program.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::{Opening, Schnorr, Seat, SecretId};

use crate::anchor::{self, Challenge};
use crate::hash::hash;
use crate::lifecycle::{self, Leaked};
use crate::pool::Proof;
use crate::program::{self, Action, Caller, Config, Error, Head, Request};
use crate::release::{self, Given};
use crate::store::{self, Change, Key, List, Payment, Store, MAX_LISTED};
use crate::summons::{self, Answer, SummonsId};
use crate::tokens::Asset;
use crate::transcript::{Anchor, Piece};
use crate::{bond, formation, AccountId};

/// A record as the sender found it, `None` if there is none.
pub type Claim = (Key, Option<Vec<u8>>);

#[allow(clippy::large_enum_variant)] // Handled one at a time.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Message {
    /// To the root, which holds [`Head`]. `claims` are the other records the instruction needs, in key order.
    Execute { caller: Caller, now: u64, instruction: Instruction, claims: Vec<Claim> },
    /// From the root to the account of a record: check that it holds `expect`, then store `write`, if any.
    Apply { key: Key, expect: Option<Vec<u8>>, write: Option<Vec<u8>> },
    /// From the root to the account of a list.
    List(Change),
    /// From any program to the account of a record, which answers with LEZ's `StateReply`: the record, as Borsh writes
    /// it, or nothing if there is none. So other programs can read what Wardens keep, such as a secret's key and state.
    Read,
}

impl Message {
    /// The record a message from the root is for.
    pub fn record(&self) -> Option<&Key> {
        match self {
            Self::Execute { .. } | Self::Read => None,
            Self::Apply { key, .. } | Self::List(Change { key, .. }) => Some(key),
        }
    }
}

#[allow(clippy::large_enum_variant)] // A message holds one.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Instruction {
    /// Anyone may start a program that has not started. Check the configuration before using it.
    Initialize(Config),
    PostBeacon {
        entropy: [u8; 32],
        made_at: u64,
    },
    RequestSecret(Request),
    Assign {
        secret: SecretId,
        beacon: u64,
    },
    Reassign {
        secret: SecretId,
    },
    RetireCohort {
        cohort: u64,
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
        /// Where the cohort's other wardens reach it: its account's address in Logos Chat.
        chat: [u8; 32],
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
    RaiseEvent {
        secret: SecretId,
        action: Action,
        /// The recipient that a release to a named key names, or the point of a derivation, as `Point::eighth` gives it.
        point: Option<[u8; 32]>,
        /// The account that pays the wardens. It signs the payment, whoever raises the event.
        payer: AccountId,
    },
    /// Whoever has a secret that was never released shows it.
    ReportMisuse {
        secret: SecretId,
        proof: Schnorr,
    },
    Give {
        event: u64,
        given: Given,
        share: Option<Piece>,
    },
    Complain {
        event: u64,
        seat: Seat,
        share: Piece,
        opening: Opening,
    },
    Complete {
        event: u64,
        seats: Vec<Seat>,
    },
    Miss {
        event: u64,
        seat: Seat,
        proof: Proof,
    },
    Leave {
        cohort: u64,
    },
    StartReplacement {
        cohort: u64,
        seat: Seat,
    },
    Replace {
        beacon: u64,
        proofs: Vec<Proof>,
        place: Proof,
    },
    StartMove {
        cohort: u64,
        source: u64,
        secrets: Vec<SecretId>,
        dealers: Vec<Seat>,
    },
    Succeed {
        cohort: u64,
    },
    FindHeir {
        cohort: u64,
        beacon: u64,
    },
    TakeBond {
        cohort: u64,
        seat: Seat,
        proof: Proof,
    },
    Leak {
        leaked: Leaked,
        share: Piece,
        proof: Schnorr,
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
        Instruction::Initialize(config) => program::initialize(store, now, config.clone()).map(done),
        Instruction::PostBeacon { entropy, made_at } => {
            program::post_beacon(store, caller, now, entropy, *made_at).map(Outcome::Number)
        }
        Instruction::RequestSecret(request) => program::request_secret(store, caller, now, request).map(Outcome::Id),
        Instruction::Assign { secret, beacon } => program::assign(store, now, secret, *beacon).map(Outcome::Assigned),
        Instruction::Reassign { secret } => program::reassign(store, now, secret).map(done),
        Instruction::RetireCohort { cohort } => program::retire_cohort(store, now, *cohort).map(done),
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
            bond::register(store, caller, now, *key, possession, *bond, proof).map(done)
        }
        Instruction::AddBond { amount, proof } => bond::add(store, caller, now, *amount, proof).map(done),
        Instruction::Unbond { amount, proof } => bond::unbond(store, caller, now, *amount, proof).map(done),
        Instruction::CollectBond => bond::collect(store, caller, now).map(done),
        Instruction::Rejoin { proof } => bond::rejoin(store, caller, now, proof).map(done),
        Instruction::StartDraw => formation::start_draw(store, now).map(done),
        Instruction::PostDraw { beacon, proofs } => {
            formation::post_draw(store, now, *beacon, proofs).map(Outcome::Number)
        }
        Instruction::Ready { cohort, chat } => formation::ready(store, caller, now, *cohort, *chat).map(done),
        Instruction::Form { proofs } => formation::form(store, now, proofs).map(Outcome::Formed),
        Instruction::Summon { cohort, seat, secrets } => {
            summons::summon(store, caller, now, *cohort, *seat, secrets).map(done)
        }
        Instruction::Answer { summons, answer } => {
            summons::answer(store, caller, now, summons, answer.as_ref()).map(done)
        }
        Instruction::LoseSeat { summons, proof } => summons::lose_seat(store, now, summons, proof).map(done),
        Instruction::RaiseEvent { secret, action, point, payer } => {
            release::raise(store, caller, now, secret, *action, *point, *payer).map(Outcome::Number)
        }
        Instruction::ReportMisuse { secret, proof } => {
            lifecycle::report_misuse(store, caller, now, secret, proof).map(done)
        }
        Instruction::Give { event, given, share } => {
            release::give(store, caller, now, *event, given, share.as_ref()).map(done)
        }
        Instruction::Complain { event, seat, share, opening } => {
            release::complain(store, caller, now, *event, *seat, share, opening).map(done)
        }
        Instruction::Complete { event, seats } => release::complete(store, now, *event, seats).map(done),
        Instruction::Miss { event, seat, proof } => release::miss(store, caller, now, *event, *seat, proof).map(done),
        Instruction::Leave { cohort } => lifecycle::leave(store, caller, *cohort).map(done),
        Instruction::StartReplacement { cohort, seat } => {
            formation::start_replacement(store, now, *cohort, *seat).map(done)
        }
        Instruction::Replace { beacon, proofs, place } => {
            formation::replace(store, now, *beacon, proofs, place).map(Outcome::Id)
        }
        Instruction::StartMove { cohort, source, secrets, dealers } => {
            anchor::start_move(store, caller, now, *cohort, *source, secrets, dealers).map(Outcome::Number)
        }
        Instruction::Succeed { cohort } => lifecycle::succeed(store, now, *cohort).map(done),
        Instruction::FindHeir { cohort, beacon } => {
            lifecycle::find_heir(store, now, *cohort, *beacon).map(Outcome::Assigned)
        }
        Instruction::TakeBond { cohort, seat, proof } => {
            lifecycle::take_bond(store, caller, now, *cohort, *seat, proof).map(done)
        }
        Instruction::Leak { leaked, share, proof } => lifecycle::leak(store, caller, leaked, share, proof).map(done),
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
    /// What the root tells its records: a [`Message::Apply`] for each claim, and a [`Message::List`] for each change to a
    /// list.
    pub records: Vec<Message>,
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
        records: others.map(apply).chain(store.changes().iter().cloned().map(Message::List)).collect(),
        payments: store.payments().to_vec(),
        asset,
    })
}

/// A record's part of [`Message::Apply`], once it knows that the root sent it. Returns what to store, if anything, or
/// `None` if it does not hold what was claimed.
pub fn run_record(held: &[u8], expect: Option<Vec<u8>>, write: Option<Vec<u8>>) -> Option<Option<Vec<u8>>> {
    (expect.as_deref().unwrap_or_default() == held).then_some(write)
}

/// A list's part of [`Message::List`], once it knows that the root sent it. Returns what to store, if anything, or `None`
/// if the list is full or the record is none.
pub fn run_list(held: &[u8], change: &Change) -> Option<Option<Vec<u8>>> {
    let mut list = if held.is_empty() { List::default() } else { List::try_from_slice(held).ok()? };
    let place = list.0.iter().position(|account| *account == change.account);
    match (place, change.add) {
        (None, true) if list.0.len() == MAX_LISTED => return None,
        (None, true) => list.0.push(change.account),
        (Some(place), false) => drop(list.0.remove(place)),
        _ => return Some(None),
    }
    Some(Some(borsh::to_vec(&list).expect("writing to memory")))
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
        let Effects { head, records: told, .. } =
            run_root(&held(&root_key()), Caller::Account([1; 32]), 0, instruction, claims)?;
        next.extend(head.map(|head| (root_key(), head)));
        for message in told {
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
        assert_eq!(
            send(&mut records, &initialize, vec![]),
            Err(Error::NotLoaded(store::key::<program::Capacities>(&())))
        );
        let mut claims: Vec<Claim> = [3, 10, 11].map(|tag| (vec![tag], None)).to_vec();
        let snapshot = store::key::<program::Snapshot>(&program::Capacities::default().digest());
        claims.push((snapshot, None));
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
    fn lists_change_without_claims() {
        let change = |i: u16, add| Change { key: vec![14], account: crate::testing::account(i), add };
        let mut held = vec![];
        let mut run = |change: &Change| {
            let write = run_list(&held, change)?;
            held = write.unwrap_or(held.clone());
            Some(List::try_from_slice(&held).unwrap().0.len())
        };
        let full = MAX_LISTED as u16;
        assert_eq!(run(&change(1, true)), Some(1));
        assert_eq!(run(&change(1, true)), Some(1));
        assert_eq!(run(&change(2, false)), Some(1));
        assert_eq!(run(&change(2, true)), Some(2));
        assert_eq!(run(&change(1, false)), Some(1));
        (3..=full + 1).for_each(|i| assert_eq!(run(&change(i, true)), Some(usize::from(i) - 1)));
        assert_eq!(run(&change(1, true)), None);
        assert_eq!(run(&change(7, true)), Some(MAX_LISTED), "it is in there");
        assert_eq!(List::try_from_slice(&held).unwrap().0[0], crate::testing::account(2));
        assert_eq!(run_list(&[1], &change(1, true)), None);
    }

    #[test]
    fn claims_come_once_and_not_for_the_root() {
        let records = BTreeMap::from([(
            root_key(),
            borsh::to_vec(&Head {
                config: config(),
                beacons: 0,
                events: 0,
                requests: 0,
                cohorts: 0,
                kept: 0,
                short: false,
                slots: 0,
            })
            .unwrap(),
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
