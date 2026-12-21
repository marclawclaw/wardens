use std::collections::BTreeMap;
use std::prelude::v1::*;
use std::vec;

use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha20Rng;
use wardens_threshold::EncryptionSecret;

use super::*;
use crate::testing::{self, Chain, HOUR, SOURCE};

const REQUESTER: Caller = Caller::Program([2; 32]);
const RAISER: Caller = Caller::Program([3; 32]);
const PAYER: AccountId = [4; 32];

fn chain_with(seat_bond: u128) -> Chain {
    let mut chain = Chain::new(Config { seat_bond, ..testing::config(16, 11) });
    chain.run(|store| register_extension(store, &extension())).unwrap();
    chain
}

fn extension_id() -> [u8; 32] {
    hash("extension", &[&borsh::to_vec(&extension()).unwrap()])
}

impl Chain {
    fn capacities(&self) -> Capacities {
        self.read(&())
    }

    fn cohorts(&mut self, count: usize) {
        for _ in 0..count {
            self.cohort(1..=16);
        }
    }

    fn request(&mut self, value: u128) -> Result<SecretId, Error> {
        let (now, request) = (self.now, self.sound(value));
        self.run(|store| request_secret(store, REQUESTER, now, &request))
    }

    fn sound(&self, value: u128) -> Request {
        let recipient = EncryptionSecret::from_bytes([5; 32]).unwrap().public().eighth();
        let (extension, capacities) = (extension_id(), self.snapshot());
        Request { extension, events: vec![0, 2], recipient, value, context: [0; 32], payer: PAYER, capacities }
    }

    fn beacon(&mut self, entropy: u8, made_at: u64) -> Result<u64, Error> {
        let now = self.now;
        self.run(|store| post_beacon(store, SOURCE, now, &[entropy; 32], made_at))
    }

    /// The name of the present capacities' snapshot, which has them.
    fn snapshot(&self) -> [u8; 32] {
        let capacities = self.capacities();
        let digest = hash("capacities", &[&borsh::to_vec(&capacities).unwrap()]);
        assert_eq!(self.read::<Snapshot>(&digest).capacities, capacities);
        digest
    }

    fn assign(&mut self, id: &SecretId, beacon: u64) -> Result<Option<u64>, Error> {
        let now = self.now;
        self.run(|store| assign(store, now, id, beacon))
    }
}

fn extension() -> Extension {
    let event = |action| EventType { action, raiser: RAISER };
    Extension {
        requesters: vec![REQUESTER],
        events: [Action::Release, Action::Derive, Action::Retire].map(event).to_vec(),
    }
}

#[test]
fn an_extension_is_registered_once_and_never_changes() {
    let mut chain = chain_with(1000);
    assert_eq!(chain.run(|store| register_extension(store, &extension())), Err(Error::Exists));
    let mut other = extension();
    other.events[0].raiser = Caller::Account([3; 32]);
    let id = chain.run(|store| register_extension(store, &other)).unwrap();
    assert_ne!(id, extension_id());
    assert_eq!(chain.read::<Extension>(&extension_id()), extension());
    for (requesters, events) in [(0, 1), (1, 0), (17, 1), (1, 17)] {
        let event = extension().events[0];
        let extension = Extension { requesters: vec![REQUESTER; requesters], events: vec![event; events] };
        assert_eq!(chain.run(|store| register_extension(store, &extension)), Err(Error::Invalid));
    }
}

#[test]
fn a_request_fixes_its_policy() {
    let mut chain = chain_with(1000);
    let now = chain.now;
    let sound = chain.sound(100);
    let id = chain.request(100).unwrap();
    let secret: Secret = chain.read(&id);
    assert_eq!((secret.requester, &secret.events, secret.value), (REQUESTER, &vec![0, 2], 100));
    assert_eq!(secret.recipient, *EncryptionSecret::from_bytes([5; 32]).unwrap().public().as_bytes());
    assert_ne!(chain.request(100).unwrap(), id);

    assert_eq!(chain.run(|store| request_secret(store, RAISER, now, &sound)), Err(Error::Forbidden));
    // Signed by the program's account, which is not the program.
    let signed = Caller::Account([2; 32]);
    assert_eq!(chain.run(|store| request_secret(store, signed, now, &sound)), Err(Error::Forbidden));
    let wrong = [
        Request { events: vec![], ..sound.clone() },
        Request { events: vec![3], ..sound.clone() },
        Request { events: vec![2, 0], ..sound.clone() },
        Request { events: vec![0, 0], ..sound.clone() },
        Request { value: 0, ..sound.clone() },
        // y = 2 is on no point; y = 0 is on one of order 4, whose eighth-fold is the identity.
        Request { recipient: core::array::from_fn(|i| if i == 0 { 2 } else { 0 }), ..sound.clone() },
        Request { recipient: [0; 32], ..sound.clone() },
    ];
    for request in wrong {
        assert_eq!(chain.run(|store| request_secret(store, REQUESTER, now, &request)), Err(Error::Invalid));
    }
    let unknown = Request { extension: [8; 32], ..sound };
    assert_eq!(chain.run(|store| request_secret(store, REQUESTER, now, &unknown)), Err(Error::NotFound));
}

/// Any `t` colluders lose at least `m` times the value.
#[test]
fn reservations_cover_the_value() {
    let chain = chain_with(1000);
    let config = chain.read::<Head>(&()).config;
    for value in (1..500).chain([u64::MAX.into()]) {
        let reserved = reservation(&config, value).unwrap() * config.params.t() as u128;
        assert!(reserved * 100 >= value * u128::from(config.margin));
    }
    assert_eq!(reservation(&config, u128::MAX), Err(Error::TooMuch));
    let mut chain = chain;
    // 1000 a seat, 11 seats, a margin of 1.5.
    assert!(chain.request(7_333).is_ok());
    assert_eq!(chain.request(7_334), Err(Error::TooMuch));
}

#[test]
fn only_the_source_feeds_the_beacon_and_its_time_never_goes_back() {
    let mut chain = chain_with(1000);
    let now = chain.now;
    assert_eq!(chain.run(|store| post_beacon(store, REQUESTER, now, &[1; 32], now)), Err(Error::Forbidden));
    assert_eq!(chain.beacon(1, now + 2 * HOUR + 1), Err(Error::Invalid));
    assert_eq!(chain.beacon(1, now + 2 * HOUR), Ok(0));
    assert_eq!(chain.beacon(1, now), Ok(1));
    let [first, second] = [0, 1].map(|number| chain.read::<Beacon>(&number));
    assert_eq!(second.made_at, first.made_at);
    assert_ne!(first.value, second.value);
}

#[test]
fn the_beacon_must_be_the_first_made_after_the_request() {
    let mut chain = chain_with(1000);
    chain.cohorts(8);
    let id = chain.request(10).unwrap();
    let requested = chain.now;
    assert_eq!(chain.assign(&id, 0), Err(Error::NotFound));
    // Posted after the request, but the source's clock could put it before.
    chain.now += 3 * HOUR;
    for (number, made_at) in
        [requested - HOUR, requested + 1, requested + 2 * HOUR + MAX_CLOCK_SKEW].into_iter().enumerate()
    {
        chain.beacon(number as u8, made_at).unwrap();
        assert_eq!(chain.assign(&id, number as u64), Err(Error::WrongBeacon));
    }
    chain.beacon(3, requested + 2 * HOUR + MAX_CLOCK_SKEW + 1).unwrap();
    chain.beacon(4, requested + 3 * HOUR).unwrap();
    assert_eq!(chain.assign(&id, 4), Err(Error::WrongBeacon));
    let cohort = chain.assign(&id, 3).unwrap().unwrap();
    assert_eq!(chain.read::<Secret>(&id).state, State::Assigned { cohort, since: chain.now, run: None });
    assert_eq!(chain.assign(&id, 3), Err(Error::WrongState));
}

/// Once the beacon is known, nothing anyone does to the other cohorts' capacity, or by waiting, changes the outcome.
#[test]
fn an_assignment_cannot_be_steered() {
    let mut chain = chain_with(1000);
    chain.cohorts(8);
    let id = chain.request(10).unwrap();
    assert_eq!(chain.read::<Requested>(&0), Requested(id));
    let requested = chain.capacities();
    chain.now += 5 * HOUR;
    chain.beacon(1, chain.now).unwrap();
    let mut honest = chain.clone();
    let expected = honest.assign(&id, 0).unwrap();

    // More cohorts, and other secrets taking room.
    chain.cohorts(4);
    for _ in 0..10 {
        let other = chain.request(500).unwrap();
        chain.now += 3 * HOUR;
        let beacon = chain.beacon(7, chain.now).unwrap();
        chain.assign(&other, beacon).unwrap();
    }
    assert_ne!(chain.capacities(), requested);
    assert_eq!(chain.assign(&id, 0).unwrap(), expected);
}

#[test]
fn a_secret_without_room_waits_for_new_randomness() {
    let mut chain = chain_with(1000);
    let id = chain.request(7_333).unwrap();
    chain.now += 5 * HOUR;
    chain.beacon(1, chain.now).unwrap();
    assert_eq!(chain.assign(&id, 0), Ok(None));
    assert_eq!(chain.assign(&id, 0), Err(Error::WrongBeacon));

    // Two secrets that each fill a cohort, for two cohorts: the second goes where there is room.
    chain.cohorts(2);
    let ids = [chain.request(7_333).unwrap(), chain.request(7_333).unwrap(), chain.request(7_333).unwrap()];
    chain.now += 5 * HOUR;
    let beacon = chain.beacon(2, chain.now).unwrap();
    let first = chain.assign(&ids[0], beacon).unwrap().unwrap();
    let second = chain.assign(&ids[1], beacon).unwrap().unwrap();
    assert_ne!(first, second);
    assert_eq!(chain.assign(&ids[2], beacon), Ok(None));
    let waiting = State::Pending { since: chain.now, capacities: chain.snapshot() };
    assert_eq!(chain.read::<Secret>(&ids[2]).state, waiting);
}

#[test]
fn cohorts_are_drawn_by_capacity_and_never_overcommitted() {
    let rng = &mut ChaCha20Rng::seed_from_u64(1);
    let mut chain = chain_with(100_000);
    chain.cohorts(5);
    let mut reserved = BTreeMap::new();
    for round in 0..60 {
        let ids: Vec<_> = (0..5).map(|_| chain.request(rng.gen_range(1..200_000)).unwrap()).collect();
        chain.now += 3 * HOUR;
        let beacon = chain.beacon(round, chain.now).unwrap();
        let mut order = ids.clone();
        order.shuffle(rng);
        for id in order {
            if let Some(cohort) = chain.assign(&id, beacon).unwrap() {
                *reserved.entry(cohort).or_insert(0) += chain.read::<Secret>(&id).reservation;
            }
        }
        for capacity in chain.capacities().0 {
            assert_eq!(capacity.free + reserved.get(&capacity.cohort).unwrap_or(&0), 100_000);
        }
    }

    // A cohort with three times another's room gets three times its secrets.
    let snapshot = Capacities(vec![Capacity { cohort: 0, free: 300 }, Capacity { cohort: 1, free: 100 }]);
    let trials = 4_000u32;
    let hits = (0..trials)
        .filter(|trial| point(&hash("assign", &[&trial.to_le_bytes()]), 0, 400) < snapshot.0[0].free)
        .count();
    let expected = f64::from(trials) * 0.75;
    assert!((hits as f64 - expected).abs() < 5.0 * (expected * 0.25).sqrt());
}

#[test]
fn the_program_starts_once_with_a_sound_configuration() {
    let mut chain = chain_with(u128::MAX / MAX_COHORTS as u128);
    let config = chain.read::<Head>(&()).config;
    assert_eq!(chain.run(|store| initialize(store, 0, config.clone())), Err(Error::Exists));
    let wrong = [
        Config { margin: 100, ..config.clone() },
        Config { seat_bond: 0, ..config.clone() },
        Config { quorum: 10, ..config.clone() },
        Config { quorum: 17, ready_quorum: 17, ..config.clone() },
        Config { quorum: 14, ..config.clone() },
        Config { ready_quorum: 12, ..config.clone() },
        Config { ready_quorum: 17, ..config.clone() },
        Config { fine: u128::MAX, ..config.clone() },
        Config { fee: MILLION + 1, ..config.clone() },
        Config { reward: 101, ..config.clone() },
        Config { draw_time: config.unbonding_time, ..config.clone() },
        Config { draw_time: config.beacon_margin + MAX_CLOCK_SKEW, ..config.clone() },
        Config { seat_bond: config.seat_bond + 1, ..config },
    ];
    for config in wrong {
        let mut store = Store::new([0, 3, 10, 11].map(|tag| (vec![tag], None)));
        assert_eq!(initialize(&mut store, 0, config), Err(Error::Invalid));
    }
}

#[test]
fn a_run_without_its_records_fails() {
    let chain = chain_with(1000);
    let request = chain.sound(10);
    let mut store = Store::new([]);
    let error = request_secret(&mut store, REQUESTER, chain.now, &request).unwrap_err();
    assert_eq!(error, Error::NotLoaded(vec![0]));
    assert_eq!(store.put(&(), &Capacities::default()), Err(Error::NotLoaded(vec![3])));
}

#[test]
fn a_run_reads_what_it_wrote() {
    let mut store = Store::new([(vec![3], Some(borsh::to_vec(&Capacities::default()).unwrap()))]);
    let full = Capacities(vec![Capacity { cohort: 1, free: 0 }]);
    store.put(&(), &full).unwrap();
    assert_eq!(store.get::<Capacities>(&()), Ok(full));
}

#[test]
fn a_request_pays_by_its_value() {
    let mut chain = Chain::new(Config { fee: 2_500, ..testing::config(16, 11) });
    chain.run(|store| register_extension(store, &extension())).unwrap();
    for (value, fee) in [(1, 1), (400, 1), (401, 2), (7_333, 19)] {
        chain.request(value).unwrap();
        assert_eq!(chain.paid, vec![Payment::In { from: PAYER, amount: fee }]);
    }
    assert_eq!(chain.read::<Head>(&()).kept, 23);
    chain.cohorts(1);
    let mut free = chain_with(1000);
    free.request(1).unwrap();
    assert!(free.paid.is_empty());
}

#[test]
fn a_part_is_rounded_down_and_never_overflows() {
    for (amount, percent, expected) in [(0, 50, 0), (99, 50, 49), (101, 99, 99), (250, 10, 25), (7, 0, 0)] {
        assert_eq!(part(amount, percent), expected);
    }
    assert_eq!(part(u128::MAX, 100), u128::MAX);
}

fn run_record(stage: Stage) -> Run {
    Run { starter: 1, secrets: vec![], stage, source: None }
}

impl Chain {
    fn reassign(&mut self, id: &SecretId) -> Result<(), Error> {
        let now = self.now;
        self.run(|store| reassign(store, now, id))
    }

    /// Secrets assigned to the only cohort, and what they left it.
    fn assigned(&mut self, values: &[u128]) -> Vec<SecretId> {
        let ids: Vec<_> = values.iter().map(|&value| self.request(value).unwrap()).collect();
        self.now += 5 * HOUR;
        let beacon = self.beacon(1, self.now).unwrap();
        ids.iter().for_each(|id| assert!(self.assign(id, beacon).unwrap().is_some()));
        ids
    }

    fn change_cohort(&mut self, f: impl Fn(&mut Cohort)) {
        let mut cohort: Cohort = self.read(&0);
        f(&mut cohort);
        self.write(&0, &cohort);
    }

    /// Has a run of the cohort's try to make a secret.
    fn tried(&mut self, id: &SecretId, stage: Stage) {
        let mut secret: Secret = self.read(id);
        let State::Assigned { run, .. } = &mut secret.state else { unreachable!() };
        *run = Some(7);
        self.write(id, &secret);
        self.write(&(0, 7), &run_record(stage));
    }

    fn waits(&self, id: &SecretId) {
        let waiting = State::Pending { since: self.now, capacities: self.snapshot() };
        assert_eq!(self.read::<Secret>(id).state, waiting);
    }
}

/// A cohort that closes takes no more secrets, and the ones it never made go elsewhere.
#[test]
fn a_closed_cohort_gives_back_what_it_did_not_make() {
    let mut chain = chain_with(1000);
    chain.cohorts(1);
    let ids = chain.assigned(&[10, 20]);
    let late = chain.request(30).unwrap();
    assert_eq!(chain.reassign(&ids[0]), Err(Error::WrongState), "the cohort is open, and has time");
    assert_eq!(chain.run(|store| retire_cohort(store, 0, 0)), Err(Error::WrongState));
    chain.change_cohort(|cohort| cohort.phase = Phase::Closed);
    assert_eq!(chain.reassign(&late), Err(Error::WrongState), "it is with no cohort");

    let mut retired = chain.clone();
    retired.run(|store| retire_cohort(store, 0, 0)).unwrap();
    assert_eq!(retired.capacities(), Capacities::default());

    for stage in [Stage::Dealing { since: 0 }, Stage::Active { anchor: anchor() }] {
        chain.tried(&ids[0], stage);
        assert_eq!(chain.reassign(&ids[0]), Err(Error::WrongState), "the last run may make it");
    }
    chain.tried(&ids[0], Stage::Failed { guilty: vec![] });
    chain.reassign(&ids[0]).unwrap();
    assert_eq!(chain.capacities(), Capacities::default());
    chain.waits(&ids[0]);
    chain.reassign(&ids[1]).unwrap();
    chain.waits(&ids[1]);

    // Drawn, but closed since.
    let mut chain = chain_with(1000);
    chain.cohorts(1);
    let id = chain.request(10).unwrap();
    chain.change_cohort(|cohort| cohort.phase = Phase::Closed);
    chain.now += 5 * HOUR;
    let beacon = chain.beacon(1, chain.now).unwrap();
    assert!(!chain.read::<Head>(&()).short);
    assert_eq!(chain.assign(&id, beacon), Ok(None));
    assert!(chain.read::<Head>(&()).short);
    assert_eq!(chain.capacities(), Capacities::default());
    chain.waits(&id);
    assert_eq!(chain.assign(&id, beacon), Err(Error::WrongBeacon), "by a new beacon");
}

fn anchor() -> crate::transcript::Anchor {
    crate::transcript::Anchor { dealers: vec![], keys: vec![], transcript: [0; 32], shares: [0; 32] }
}

/// Wardens that refuse every run cannot hold on to a secret.
#[test]
fn a_cohort_that_makes_nothing_closes() {
    let mut chain = chain_with(1000);
    chain.cohorts(1);
    let ids = chain.assigned(&[700, 1400]);
    let left = chain.capacities().0[0].free;
    chain.tried(&ids[0], Stage::Failed { guilty: vec![] });
    chain.now += 72 * HOUR - 1;
    assert_eq!(chain.reassign(&ids[0]), Err(Error::WrongState));
    chain.now += 1;
    let mut busy = chain.clone();
    chain.reassign(&ids[0]).unwrap();
    assert_eq!(chain.read::<Cohort>(&0).phase, Phase::Closed);
    assert_eq!(chain.capacities(), Capacities::default());
    chain.waits(&ids[0]);

    // One that made others meanwhile had too much to do: it goes on, with the room the secret took.
    let made = busy.now - 72 * HOUR + 1;
    busy.change_cohort(|cohort| cohort.made = made);
    busy.reassign(&ids[0]).unwrap();
    assert_eq!(busy.read::<Cohort>(&0).phase, Phase::Open);
    let reservation = busy.read::<Secret>(&ids[0]).reservation;
    assert_eq!(busy.capacities().0, vec![Capacity { cohort: 0, free: left + reservation }]);
    busy.waits(&ids[0]);
}

/// Full cohorts cost an assignment nothing but a look at the list.
#[test]
fn an_assignment_does_not_load_full_cohorts() {
    let mut chain = chain_with(1000);
    chain.cohorts(20);
    let full: Vec<_> = chain.capacities().0.iter().map(|capacity| Capacity { free: 1, ..*capacity }).collect();
    let now = chain.now;
    chain.run(|store| Capacities(full.clone()).save(store, now)).unwrap();
    let id = chain.request(7_333).unwrap();
    chain.now += 5 * HOUR;
    let beacon = chain.beacon(1, chain.now).unwrap();
    let mut loaded = 0;
    let now = chain.now;
    chain
        .run(|store| {
            let result = assign(store, now, &id, beacon);
            loaded = store.loaded().keys().filter(|key| key[0] == Cohort::TAG).count();
            result
        })
        .unwrap();
    assert_eq!(loaded, 0);
}

/// A request names the capacities of some minutes ago, which every assignment changes. Older ones only if they are still
/// the same.
#[test]
fn a_request_names_recent_capacities() {
    let mut chain = chain_with(1000);
    chain.cohorts(2);
    let old = chain.snapshot();
    let request = Request { context: [1; 32], ..chain.sound(10) };
    chain.now += SNAPSHOT_LIFE;
    let now = chain.now;
    chain.run(|store| request_secret(store, REQUESTER, now, &request)).unwrap();
    // Assignments change them.
    let mut changed = chain.capacities();
    changed.0[0].free -= 1;
    let now = chain.now;
    chain.run(|store| changed.save(store, now)).unwrap();
    let again = Request { context: [2; 32], ..request.clone() };
    chain.run(|store| request_secret(store, REQUESTER, now + SNAPSHOT_LIFE - 1, &again)).unwrap();
    // Once it is that old, only the present ones will do.
    let late = Request { context: [3; 32], ..request.clone() };
    chain.now += SNAPSHOT_LIFE;
    let now = chain.now;
    assert_eq!(chain.run(|store| request_secret(store, REQUESTER, now, &late)).unwrap_err(), Error::WrongState);
    let fresh = Request { context: [4; 32], capacities: chain.snapshot(), ..request.clone() };
    let now = chain.now;
    let id = chain.run(|store| request_secret(store, REQUESTER, now, &fresh)).unwrap();
    assert_eq!(chain.read::<Secret>(&id).state, State::Pending { since: now, capacities: chain.snapshot() });
    assert_ne!(old, chain.snapshot());
}
