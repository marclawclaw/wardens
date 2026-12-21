//! The program as LEZ runs it, for tests: each instruction sees only the records a dry run found it needs, and takes
//! effect whole or not at all. After each, the books must balance.
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::prelude::v1::*;

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use wardens_threshold::{share_key, EncryptionSecret, Params};

use crate::bond::{self, PoolRoot, Registration};
use crate::cohort::{Cohort, Phase, Standing, Warden};
use crate::formation::Formation;
use crate::message::run_list;
use crate::pool::{Node, Pool, Proof};
use crate::program::{initialize, Caller, Capacities, Capacity, Config, Error, Head, Secret, State};
use crate::release::{Event, Gift};
use crate::store::{dry_run, key, Key, List, Payment, Record, Store};
use crate::summons::{inbox, Summons, SummonsId};
use crate::tokens::Asset;
use crate::AccountId;

pub const SOURCE: Caller = Caller::Program([201; 32]);
pub const HOUR: u64 = 3_600_000;
pub const SEAT_BOND: u128 = 1000;
pub const FINE: u128 = 10;
pub const LEAST: u128 = SEAT_BOND + FINE;

pub fn config(n: u16, t: u16) -> Config {
    Config {
        program: [9; 32],
        params: Params::new(n, t).unwrap(),
        margin: 150,
        asset: Asset::Native,
        seat_bond: SEAT_BOND,
        capacity_target: SEAT_BOND,
        draw_time: 10 * HOUR,
        ready_time: HOUR,
        ready_quorum: n.min(t + 2),
        fee: 0,
        fine: FINE,
        reward: 25,
        summons_fee: 7,
        answer_time: 24 * HOUR,
        beacon_source: SOURCE,
        beacon_margin: 2 * HOUR,
        unbonding_time: 20 * HOUR,
        quorum: n.min(t + 1),
        run_time: HOUR,
        challenge_time: 24 * HOUR,
        generation_time: 72 * HOUR,
        release_time: HOUR,
        event_time: HOUR / 10,
        event_fee: 3,
        leak_reward: 100,
    }
}

pub fn account(i: u16) -> AccountId {
    let mut account = [0; 32];
    account[..2].copy_from_slice(&i.to_le_bytes());
    account
}

pub fn signer(i: u16) -> Caller {
    Caller::Account(account(i))
}

pub fn share_key(i: u16) -> EncryptionSecret {
    EncryptionSecret::random(&mut ChaCha20Rng::seed_from_u64(i.into()))
}

#[derive(Clone)]
pub struct Chain {
    pub records: BTreeMap<Key, Vec<u8>>,
    /// What the escrow holds.
    pub escrow: u128,
    /// The payments of the last instruction.
    pub paid: Vec<Payment>,
    pub now: u64,
}

impl Chain {
    pub fn new(config: Config) -> Self {
        let mut chain = Chain { records: BTreeMap::new(), escrow: 0, paid: vec![], now: 100 * HOUR };
        let now = chain.now;
        chain.run(|store| initialize(store, now, config.clone())).unwrap();
        chain
    }

    pub fn run<T>(&mut self, mut f: impl FnMut(&mut Store) -> Result<T, Error>) -> Result<T, Error> {
        let fetch = |key: &Key| Ok::<_, Infallible>(self.records.get(key).cloned());
        let (first, store) = dry_run(fetch, &mut f).unwrap();
        // The records found are enough for the program, and lead it to the same writes.
        let mut strict = Store::new(store.loaded().clone());
        let result = f(&mut strict);
        assert_eq!(result.is_ok(), first.is_ok());
        assert_eq!(strict.written(), store.written());
        assert_eq!(strict.changes(), store.changes());
        if result.is_ok() {
            self.records.extend(strict.written().clone());
            for change in strict.changes() {
                let held = self.records.get(&change.key).cloned().unwrap_or_default();
                let write = run_list(&held, change).expect("the list takes it");
                self.records.extend(write.map(|write| (change.key.clone(), write)));
            }
            self.paid = strict.payments().to_vec();
            for payment in strict.payments() {
                match payment {
                    Payment::In { amount, .. } => self.escrow += amount,
                    Payment::Out { amount, .. } => self.escrow -= amount,
                }
            }
            self.balance();
        }
        result
    }

    pub fn find<R: Record>(&self, id: &R::Id) -> Option<R> {
        self.records.get(&key::<R>(id)).map(|held| R::try_from_slice(held).unwrap())
    }

    pub fn read<R: Record>(&self, id: &R::Id) -> R {
        self.find(id).unwrap()
    }

    pub fn write<R: Record>(&mut self, id: &R::Id, record: &R) {
        self.records.insert(key::<R>(id), borsh::to_vec(record).unwrap());
    }

    pub fn config(&self) -> Config {
        self.read::<Head>(&()).config
    }

    /// Every record of a kind, with the bytes of its id.
    pub fn all<R: Record>(&self) -> Vec<(Vec<u8>, R)> {
        let own = self.records.iter().filter(|(key, _)| key[0] == R::TAG);
        own.map(|(key, held)| (key[1..].to_vec(), R::try_from_slice(held).unwrap())).collect()
    }

    /// What the escrow holds is what the records say, and the pool holds every warden's stake.
    fn balance(&self) {
        let config = self.config();
        let bonds: u128 = self.all::<Registration>().iter().map(|(_, registration)| registration.bond).sum();
        let cohorts = self.all::<Cohort>();
        let seats: u128 = cohorts.iter().flat_map(|(_, cohort)| cohort.everyone()).map(|warden| warden.bond).sum();
        let open = self.all::<Summons>().iter().filter(|(_, summons)| !summons.over).count();
        for (id, summons) in self.all::<Summons>() {
            let SummonsId { cohort, seat, by } = borsh::from_slice(&id).unwrap();
            let listed: List = borsh::from_slice(&self.records[&inbox(cohort, seat)]).unwrap();
            assert_eq!(listed.0.contains(&by), !summons.over);
        }
        let events = self.all::<Event>().into_iter().filter(|(_, event)| event.done.is_none());
        let given = |(id, _): &(Vec<u8>, Event)| {
            let number = u64::from_le_bytes(id[..].try_into().unwrap());
            config.params.seats().filter(|&seat| self.find::<Gift>(&(number, seat)).is_some()).count()
        };
        let parts: usize = events.map(|event| config.params.n() - given(&event)).sum();
        let fees = open as u128 * config.summons_fee + parts as u128 * config.event_fee;
        let owed = bonds + seats + fees + self.read::<Head>(&()).kept;
        assert_eq!(owed, self.escrow);

        assert_eq!(self.pool().prove(&[]).unwrap().0, self.read::<PoolRoot>(&()).0);
        // Between a draw and the end of its formation, the pool does not know of the new seats.
        let drawn = match self.read::<Formation>(&()) {
            Formation::Gathering { cohort } => self.read::<Cohort>(&cohort).seats,
            _ => vec![],
        };
        for (account, registration) in self.all::<Registration>() {
            if !drawn.iter().any(|warden| warden.account[..] == account) {
                assert_eq!(registration.place.map_or(0, |place| place.stake), registration.stake(&config));
            }
        }
        for (id, cohort) in cohorts {
            self.check_batches(u64::from_le_bytes(id[..].try_into().unwrap()), &cohort);
            let needed = |warden: &&Warden| warden.free.is_none() && cohort.phase != Phase::Void;
            for warden in cohort.everyone().filter(needed) {
                if warden.standing == Standing::Excluded {
                    assert!(warden.bond <= cohort.held, "a seat at fault keeps only what covers active secrets");
                    continue;
                }
                assert!(warden.bond >= cohort.held, "the active secrets are covered by every seat");
            }
        }
    }

    /// The cohort's record of what it holds is what its secrets and their events say.
    fn check_batches(&self, number: u64, cohort: &Cohort) {
        let mut batches: BTreeMap<u64, (u16, u32)> = BTreeMap::new();
        let mut held = 0;
        for (_, secret) in self.all::<Secret>() {
            if let State::Active { cohort, run, .. } = secret.state {
                if cohort == number {
                    batches.entry(run).or_default().0 += 1;
                    held += secret.reservation;
                }
            }
        }
        for (_, event) in self.all::<Event>() {
            if event.cohort == number && event.done.is_none() {
                batches.entry(event.run).or_default().1 += 1;
            }
        }
        let recorded = cohort.batches.iter().map(|batch| (batch.run, (batch.secrets, batch.events)));
        assert_eq!(recorded.collect::<BTreeMap<_, _>>(), batches);
        assert_eq!(cohort.held, held);
    }

    /// The pool, as a client has it.
    pub fn pool(&self) -> Pool {
        dry_run(|key| Ok::<_, Infallible>(self.records.get(key).cloned()), |store| bond::pool(store))
            .unwrap()
            .0
            .unwrap()
    }

    /// The proof for a warden's place, or for an empty one.
    pub fn proof(&self, i: u16) -> Proof {
        let pool = self.pool();
        let place = self.find::<Registration>(&account(i)).and_then(|registration| registration.place);
        pool.prove(&[place.map_or_else(|| pool.vacant().unwrap(), |place| place.slot)]).unwrap().1.remove(0)
    }

    pub fn register(&mut self, i: u16, bond: u128) -> Result<(), Error> {
        let key = share_key(i);
        let rng = &mut ChaCha20Rng::seed_from_u64(1);
        let possession = share_key::prove(&[&self.config().program, &account(i)], &key, rng);
        let (key, proof) = (key.public().eighth(), self.proof(i));
        let now = self.now;
        self.run(|store| bond::register(store, signer(i), now, key, &possession, bond, &proof))
    }

    pub fn registration(&self, i: u16) -> Registration {
        self.read(&account(i))
    }

    /// A cohort that takes secrets, without a draw. Its wardens are registered, with no more bond than a fine.
    pub fn cohort(&mut self, wardens: impl Iterator<Item = u16>) -> u64 {
        let mut seats = Vec::new();
        for i in wardens {
            if self.find::<Registration>(&account(i)).is_none() {
                self.register(i, LEAST.max(self.config().least_stake())).unwrap();
                let (proof, caller) = (self.proof(i), signer(i));
                // Out of the pool, so that it stays as it is.
                let all = self.registration(i).bond;
                self.run(|store| bond::unbond(store, caller, 0, all, &proof)).unwrap();
            }
            let share_key = *share_key(i).public().as_bytes();
            seats.push(Warden::new(account(i), share_key, self.config().seat_bond, 0));
        }
        let made = self.now;
        self.run(|store| {
            let mut head: Head = store.get(&())?;
            let cohort = head.cohorts;
            head.cohorts += 1;
            store.put(&(), &head)?;
            for warden in &seats {
                store.pay(Payment::In { from: warden.account, amount: warden.bond });
            }
            let (seats, pool) = (seats.clone(), Node::empty());
            let record = Cohort { phase: Phase::Open, ..Cohort::new(seats, pool, 0, 0, made) };
            store.create(&cohort, &record)?;
            let mut capacities: Capacities = store.get(&())?;
            capacities.0.push(Capacity { cohort, free: head.config.seat_bond });
            capacities.save(store, made)?;
            Ok(cohort)
        })
        .unwrap()
    }
}
