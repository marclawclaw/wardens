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
        Request { extension: extension_id(), events: vec![0, 2], recipient, value, context: [0; 32], payer: PAYER }
    }

    fn beacon(&mut self, entropy: u8, made_at: u64) -> Result<u64, Error> {
        let now = self.now;
        self.run(|store| post_beacon(store, SOURCE, now, &[entropy; 32], made_at))
    }

    fn assign(&mut self, id: &SecretId, beacon: u64, snapshot: &Capacities) -> Result<Option<u64>, Error> {
        let now = self.now;
        self.run(|store| assign(store, now, id, beacon, snapshot))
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
    let snapshot = chain.capacities();
    let id = chain.request(10).unwrap();
    let requested = chain.now;
    assert_eq!(chain.assign(&id, 0, &snapshot), Err(Error::NotFound));
    // Posted after the request, but the source's clock could put it before.
    chain.now += 3 * HOUR;
    for (number, made_at) in [requested - HOUR, requested + 1, requested + 2 * HOUR].into_iter().enumerate() {
        chain.beacon(number as u8, made_at).unwrap();
        assert_eq!(chain.assign(&id, number as u64, &snapshot), Err(Error::WrongBeacon));
    }
    chain.beacon(3, requested + 2 * HOUR + 1).unwrap();
    chain.beacon(4, requested + 3 * HOUR).unwrap();
    assert_eq!(chain.assign(&id, 4, &snapshot), Err(Error::WrongBeacon));
    let cohort = chain.assign(&id, 3, &snapshot).unwrap().unwrap();
    assert_eq!(chain.read::<Secret>(&id).state, State::Assigned { cohort });
    assert_eq!(chain.assign(&id, 3, &snapshot), Err(Error::WrongState));
}

/// Once the beacon is known, nothing anyone does to the other cohorts' capacity, or by waiting, changes the outcome.
#[test]
fn an_assignment_cannot_be_steered() {
    let mut chain = chain_with(1000);
    chain.cohorts(8);
    let snapshot = chain.capacities();
    let id = chain.request(10).unwrap();
    chain.now += 5 * HOUR;
    chain.beacon(1, chain.now).unwrap();
    let mut honest = chain.clone();
    let expected = honest.assign(&id, 0, &snapshot).unwrap();

    // More cohorts, and other secrets taking room.
    chain.cohorts(4);
    for _ in 0..10 {
        let snapshot = chain.capacities();
        let other = chain.request(500).unwrap();
        chain.now += 3 * HOUR;
        let beacon = chain.beacon(7, chain.now).unwrap();
        chain.assign(&other, beacon, &snapshot).unwrap();
    }
    let present = chain.capacities();
    assert_ne!(present, snapshot);
    assert_eq!(chain.assign(&id, 0, &present), Err(Error::WrongSnapshot));
    assert_eq!(chain.assign(&id, 0, &snapshot).unwrap(), expected);
}

#[test]
fn a_secret_without_room_waits_for_new_randomness() {
    let mut chain = chain_with(1000);
    let empty = chain.capacities();
    let id = chain.request(7_333).unwrap();
    chain.now += 5 * HOUR;
    chain.beacon(1, chain.now).unwrap();
    assert_eq!(chain.assign(&id, 0, &empty), Ok(None));
    assert_eq!(chain.assign(&id, 0, &empty), Err(Error::WrongBeacon));

    // Two secrets that each fill a cohort, for two cohorts: the second goes where there is room.
    chain.cohorts(2);
    let both = chain.capacities();
    let ids = [chain.request(7_333).unwrap(), chain.request(7_333).unwrap(), chain.request(7_333).unwrap()];
    chain.now += 5 * HOUR;
    let beacon = chain.beacon(2, chain.now).unwrap();
    let first = chain.assign(&ids[0], beacon, &both).unwrap().unwrap();
    let second = chain.assign(&ids[1], beacon, &both).unwrap().unwrap();
    assert_ne!(first, second);
    assert_eq!(chain.assign(&ids[2], beacon, &both), Ok(None));
    let waiting = State::Pending { since: chain.now, capacities: chain.capacities().digest() };
    assert_eq!(chain.read::<Secret>(&ids[2]).state, waiting);
}

#[test]
fn cohorts_are_drawn_by_capacity_and_never_overcommitted() {
    let rng = &mut ChaCha20Rng::seed_from_u64(1);
    let mut chain = chain_with(100_000);
    chain.cohorts(5);
    let mut reserved = BTreeMap::new();
    for round in 0..60 {
        let snapshot = chain.capacities();
        let ids: Vec<_> = (0..5).map(|_| chain.request(rng.gen_range(1..200_000)).unwrap()).collect();
        chain.now += 3 * HOUR;
        let beacon = chain.beacon(round, chain.now).unwrap();
        let mut order = ids.clone();
        order.shuffle(rng);
        for id in order {
            if let Some(cohort) = chain.assign(&id, beacon, &snapshot).unwrap() {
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
    assert_eq!(chain.run(|store| initialize(store, config.clone())), Err(Error::Exists));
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
        Config { draw_time: config.beacon_margin - 1, ..config.clone() },
        Config { seat_bond: config.seat_bond + 1, ..config },
    ];
    for config in wrong {
        let mut store = Store::new([0, 3, 10, 11].map(|tag| (vec![tag], None)));
        assert_eq!(initialize(&mut store, config), Err(Error::Invalid));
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

/// A cohort that closes takes no more secrets, and the ones it never made go elsewhere.
#[test]
fn a_closed_cohort_gives_back_what_it_did_not_make() {
    let mut chain = chain_with(1000);
    chain.cohorts(1);
    let snapshot = chain.capacities();
    let ids = [chain.request(10).unwrap(), chain.request(20).unwrap()];
    chain.now += 5 * HOUR;
    let beacon = chain.beacon(1, chain.now).unwrap();
    assert_eq!(chain.assign(&ids[0], beacon, &snapshot), Ok(Some(0)));
    let reassign = |chain: &mut Chain, id: &SecretId| {
        let now = chain.now;
        chain.run(|store| reassign(store, now, id))
    };
    assert_eq!(reassign(&mut chain, &ids[0]), Err(Error::WrongState), "the cohort is open");
    let mut cohort: Cohort = chain.read(&0);
    (cohort.phase, cohort.busy) = (Phase::Closed, true);
    chain.write(&0, &cohort);

    let mut other = chain.clone();
    other.write(&0, &Cohort { busy: false, ..cohort.clone() });
    reassign(&mut other, &ids[0]).unwrap();
    assert_eq!(other.capacities(), Capacities::default());

    // Drawn, but closed since.
    assert_eq!(chain.assign(&ids[1], beacon, &snapshot), Ok(None));
    assert_eq!(chain.capacities(), Capacities::default());
    assert_eq!(reassign(&mut chain, &ids[1]), Err(Error::WrongState), "it is with no cohort");
    assert_eq!(reassign(&mut chain, &ids[0]), Err(Error::WrongState), "the last run may make it");
    cohort.busy = false;
    chain.write(&0, &cohort);
    reassign(&mut chain, &ids[0]).unwrap();
    let waiting = State::Pending { since: chain.now, capacities: Capacities::default().digest() };
    assert!(ids.iter().all(|id| chain.read::<Secret>(id).state == waiting));

    chain.cohorts(1);
    let snapshot = chain.capacities();
    assert_eq!(chain.assign(&ids[0], beacon, &Capacities::default()), Err(Error::WrongBeacon), "by a new beacon");
    let id = chain.request(10).unwrap();
    chain.now += 5 * HOUR;
    let beacon = chain.beacon(2, chain.now).unwrap();
    assert_eq!(chain.assign(&id, beacon, &snapshot), Ok(Some(1)));
}
