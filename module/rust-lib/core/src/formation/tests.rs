use std::prelude::v1::*;
use std::vec;

use super::*;
use crate::program::{post_beacon, Beacon, MAX_CLOCK_SKEW};
use crate::testing::{self, account, signer, Chain, FINE, HOUR, LEAST, SEAT_BOND, SOURCE};

const WARDENS: u16 = 12;

/// 12 wardens with one to three seats' bond, for cohorts of 5.
fn chain() -> Chain {
    let mut chain = Chain::new(testing::config(5, 2));
    (1..=WARDENS).for_each(|i| chain.register(i, LEAST * u128::from(1 + i % 3)).unwrap());
    chain
}

impl Chain {
    fn start(&mut self) -> Result<(), Error> {
        let now = self.now;
        self.run(|store| start_draw(store, now))
    }

    /// A beacon value made now.
    fn tick(&mut self, entropy: u8) -> u64 {
        let now = self.now;
        self.run(|store| post_beacon(store, SOURCE, now, &[entropy; 32], now)).unwrap()
    }

    fn draw_proofs(&self, pool: &Pool, beacon: u64) -> Vec<Proof> {
        let seed = seed(self.read::<Head>(&()).cohorts, &self.read::<Beacon>(&beacon).value);
        draw::prove(pool, &seed, self.config().params.n()).unwrap()
    }

    fn post(&mut self, beacon: u64, proofs: &[Proof]) -> Result<u64, Error> {
        let now = self.now;
        self.run(|store| post_draw(store, now, beacon, proofs))
    }

    /// Starts a draw and posts it.
    fn drawn(&mut self, entropy: u8) -> u64 {
        let pool = self.pool();
        self.start().unwrap();
        self.now += 3 * HOUR;
        let beacon = self.tick(entropy);
        self.post(beacon, &self.draw_proofs(&pool, beacon)).unwrap()
    }

    fn warden(&self, cohort: u64, seat: u16) -> AccountId {
        self.read::<Cohort>(&cohort).seats[usize::from(seat) - 1].account
    }

    fn ready(&mut self, cohort: u64, seat: u16) -> Result<(), Error> {
        let (now, caller) = (self.now, Caller::Account(self.warden(cohort, seat)));
        self.run(|store| ready(store, caller, now, cohort, [seat as u8; 32]))
    }

    fn form_proofs(&self, cohort: u64) -> Vec<Proof> {
        let seat = |(i, warden): (usize, &Warden)| {
            let here = self.find::<Ready>(&(cohort, i as Seat + 1)).is_some();
            (warden.account, self.read(&warden.account), here)
        };
        let wardens: Vec<_> = self.read::<Cohort>(&cohort).seats.iter().enumerate().map(seat).collect();
        proofs(&self.config(), &mut self.pool(), &wardens).unwrap()
    }

    fn form(&mut self, cohort: u64) -> Result<bool, Error> {
        let (now, proofs) = (self.now, self.form_proofs(cohort));
        self.run(|store| form(store, now, &proofs))
    }

    fn bonds(&self, cohort: u64) -> Vec<Registration> {
        self.read::<Cohort>(&cohort).seats.iter().map(|warden| self.read(&warden.account)).collect()
    }
}

#[test]
fn drawn_wardens_form_a_cohort() {
    let mut chain = chain();
    let before = chain.clone();
    let cohort = chain.drawn(1);
    let record: Cohort = chain.read(&cohort);
    for warden in &record.seats {
        let (old, new): (Registration, Registration) = (before.read(&warden.account), chain.read(&warden.account));
        assert_eq!((warden.share_key, warden.bond), (old.share_key, SEAT_BOND));
        assert_eq!(new.bond, old.bond - SEAT_BOND);
    }
    assert_eq!((record.pool, record.beacon), (before.read::<PoolRoot>(&()).0, 0));
    assert!(chain.read::<Capacities>(&()).0.is_empty(), "no secrets before it forms");

    for seat in 1..=4 {
        chain.ready(cohort, seat).unwrap();
        assert_eq!(chain.form(cohort), Err(Error::WrongState), "there is time left, and one missing");
    }
    assert_eq!(chain.ready(cohort, 1), Err(Error::Exists));
    let outside = (1..=WARDENS).map(account).find(|id| record.seats.iter().all(|seat| seat.account != *id)).unwrap();
    let now = chain.now;
    let result = chain.run(|store| super::ready(store, Caller::Account(outside), now, cohort, [0; 32]));
    assert_eq!(result, Err(Error::Forbidden));
    let named = Caller::Program(chain.warden(cohort, 5));
    assert_eq!(chain.run(|store| super::ready(store, named, now, cohort, [0; 32])), Err(Error::Forbidden));
    chain.ready(cohort, 5).unwrap();
    chain.now += 1;
    assert_eq!(chain.form(cohort), Ok(true));
    let formed: Cohort = chain.read(&cohort);
    assert_eq!((formed.phase, formed.made), (Phase::Open, now + 1));
    assert_eq!(chain.read::<Capacities>(&()).0, vec![Capacity { cohort, free: SEAT_BOND }]);
    assert_eq!(chain.read::<Head>(&()).kept, 0);
    // The pool now has what the seats left them, which the books check.
    assert_eq!(
        chain.read::<PoolRoot>(&()).0.stake,
        (before.read::<PoolRoot>(&()).0.stake - {
            let gone = |warden: &Warden| {
                let (old, new): (Registration, Registration) =
                    (before.read(&warden.account), chain.read(&warden.account));
                old.stake(&chain.config()) - new.stake(&chain.config())
            };
            record.seats.iter().map(gone).sum::<u128>()
        })
    );
    assert_eq!(chain.form(cohort), Err(Error::WrongState));
    assert_eq!(chain.ready(cohort, 1), Err(Error::WrongState));
    assert_eq!(chain.start(), Err(Error::WrongState), "there is room enough");
}

/// A warden that is away keeps its seat: nobody is drawn in its place.
#[test]
fn an_absent_warden_keeps_its_seat_and_pays() {
    let mut chain = chain();
    let cohort = chain.drawn(2);
    let (seats, bonds) = (chain.read::<Cohort>(&cohort).seats, chain.bonds(cohort));
    (1..=4).for_each(|seat| chain.ready(cohort, seat).unwrap());
    chain.now += HOUR - 1;
    assert_eq!(chain.form(cohort), Err(Error::WrongState));
    chain.now += 1;
    assert_eq!(chain.ready(cohort, 5), Err(Error::WrongState), "too late");
    assert_eq!(chain.form(cohort), Ok(true));
    assert_eq!(chain.read::<Cohort>(&cohort).seats, seats);
    let after = chain.bonds(cohort);
    assert_eq!(after[4].bond, bonds[4].bond - FINE);
    assert_eq!((after[4].away, after[4].place), (true, None));
    for seat in 0..4 {
        assert_eq!((after[seat].bond, after[seat].away), (bonds[seat].bond, false));
    }
    assert_eq!(chain.read::<Head>(&()).kept, FINE);
}

#[test]
fn too_few_wardens_here_void_the_cohort() {
    let mut chain = chain();
    let before = chain.clone();
    let cohort = chain.drawn(3);
    (1..=3).for_each(|seat| chain.ready(cohort, seat).unwrap());
    chain.now += HOUR;
    assert_eq!(chain.form(cohort), Ok(false));
    let record: Cohort = chain.read(&cohort);
    assert_eq!(record.phase, Phase::Void);
    for (seat, warden) in record.seats.iter().enumerate() {
        let (old, new): (Registration, Registration) = (before.read(&warden.account), chain.read(&warden.account));
        assert_eq!(warden.bond, 0);
        if seat < 3 {
            assert_eq!(new, old);
        } else {
            assert_eq!((new.bond, new.away, new.place), (old.bond - FINE, true, None));
        }
    }
    assert!(chain.read::<Capacities>(&()).0.is_empty());
    // Those that were away are not in the next draw.
    let next = chain.drawn(4);
    assert_ne!(next, cohort);
    for seat in 4..=5 {
        let away = chain.warden(cohort, seat);
        assert!((1..=5).all(|seat| chain.warden(next, seat) != away));
    }
}

#[test]
fn a_draw_has_one_outcome() {
    let mut chain = chain();
    let pool = chain.pool();
    assert_eq!(chain.post(0, &[]), Err(Error::WrongState));
    let early = chain.tick(0);
    chain.start().unwrap();
    assert_eq!(chain.start(), Err(Error::WrongState));
    // Entropy that may have been known when the pool was fixed.
    chain.now += HOUR;
    // Changes to the pool since the start do not matter.
    chain.register(WARDENS + 1, 100 * LEAST).unwrap();
    // The message that started the draw may have been two minutes old by then.
    chain.now += HOUR + MAX_CLOCK_SKEW;
    let known = chain.tick(1);
    chain.now += 1;
    let (first, second) = (chain.tick(2), chain.tick(3));
    for beacon in [early, known, second] {
        let proofs = chain.draw_proofs(&pool, beacon);
        assert_eq!(chain.post(beacon, &proofs), Err(Error::WrongBeacon));
    }
    let good = chain.draw_proofs(&pool, first);
    assert_ne!(chain.draw_proofs(&chain.pool(), first), good);
    let mut swapped = good.clone();
    swapped.swap(0, 1);
    for proofs in [chain.draw_proofs(&chain.pool(), first), swapped, good[1..].to_vec(), vec![]] {
        assert_eq!(chain.post(first, &proofs), Err(Error::WrongDraw));
    }
    assert_eq!(chain.post(first, &good), Ok(0));
    assert_eq!(chain.post(first, &good), Err(Error::WrongState));
    assert_eq!(chain.start(), Err(Error::WrongState), "one formation at a time");
    chain.now += 50 * HOUR;
    assert_eq!(chain.start(), Err(Error::WrongState), "not even when it is late");
}

/// The bond of a warden in the pool stays until the draw is over, even if it asks for it back as soon as it can.
#[test]
fn a_draw_can_count_on_the_bonds_in_its_pool() {
    let mut chain = chain();
    let pool = chain.pool();
    chain.start().unwrap();
    let start = chain.now;
    for i in 1..=WARDENS {
        let (now, all, proof) = (chain.now, chain.registration(i).bond, chain.proof(i));
        chain.run(|store| bond::unbond(store, signer(i), now, all, &proof)).unwrap();
    }
    assert_eq!(chain.read::<PoolRoot>(&()).0, Node::empty());
    chain.now += 3 * HOUR;
    let beacon = chain.tick(1);
    let proofs = chain.draw_proofs(&pool, beacon);
    chain.now = start + 10 * HOUR - 1;
    for i in 1..=WARDENS {
        let now = chain.now;
        assert_eq!(chain.run(|store| bond::collect(store, signer(i), now)), Err(Error::Frozen));
    }
    let mut late = chain.clone();
    late.now += 1;
    assert_eq!(late.post(beacon, &proofs), Err(Error::WrongState));
    late.start().unwrap();

    let cohort = chain.post(beacon, &proofs).unwrap();
    (1..=5).for_each(|seat| chain.ready(cohort, seat).unwrap());
    assert_eq!(chain.form(cohort), Ok(true));
    // What is left can go.
    chain.now += 20 * HOUR;
    for i in 1..=WARDENS {
        let now = chain.now;
        chain.run(|store| bond::collect(store, signer(i), now)).unwrap();
        assert_eq!(chain.registration(i).bond, 0);
    }
}

#[test]
fn a_formation_ends_with_the_pool_as_it_should_be() {
    let mut chain = chain();
    let cohort = chain.drawn(5);
    (1..=5).for_each(|seat| chain.ready(cohort, seat).unwrap());
    let good = chain.form_proofs(cohort);
    let same = chain.pool().prove(&[0; 5]).unwrap().1;
    let mut swapped = good.clone();
    swapped.swap(0, 1);
    let now = chain.now;
    for proofs in [same, swapped] {
        assert_eq!(chain.run(|store| form(store, now, &proofs)), Err(Error::WrongPlace));
    }
    assert_eq!(chain.run(|store| form(store, now, &good[..4])), Err(Error::Invalid));
    assert_eq!(chain.form(cohort), Ok(true));
}

/// Two draws by one beacon value are still two draws.
#[test]
fn each_cohort_has_a_draw_of_its_own() {
    assert_ne!(seed(0, &[1; 32]), seed(1, &[1; 32]));
    assert_ne!(seed(0, &[1; 32]), seed(0, &[2; 32]));
}

/// A warden that does not like the draw cannot keep it from being posted by changing its own record, or the pool.
#[test]
fn nothing_a_formation_needs_changes_under_it() {
    let mut chain = chain();
    chain.register(50, 3 * LEAST).unwrap();
    let change = |chain: &mut Chain| {
        let (now, proof) = (chain.now, chain.proof(1));
        let results = [
            chain.clone().run(|store| bond::add(store, signer(1), now, 1, &proof)),
            chain.clone().run(|store| bond::unbond(store, signer(1), now, 1, &proof)),
            chain.clone().register(60, LEAST),
        ];
        assert!(results.iter().all(|result| *result == results[0]), "{results:?}");
        let mut other = chain.clone();
        let away = Registration { away: true, ..chain.registration(50) };
        other.write(&account(50), &away);
        let proof = other.proof(50);
        let back = other.run(|store| bond::rejoin(store, signer(50), now, &proof));
        assert_eq!(back.is_ok(), results[0].is_ok());
        results[0].clone()
    };
    let pool = chain.pool();
    assert_eq!(change(&mut chain), Ok(()));
    chain.start().unwrap();
    let start = chain.now;
    for (after, expected) in [
        (0, Ok(())),
        (2 * HOUR - 1, Ok(())),
        (2 * HOUR, Err(Error::Frozen)),
        (10 * HOUR - 1, Err(Error::Frozen)),
        // The draw is void by then.
        (10 * HOUR, Ok(())),
    ] {
        chain.now = start + after;
        assert_eq!(change(&mut chain), expected, "{after}");
    }
    chain.now = start + 3 * HOUR;
    let beacon = chain.tick(1);
    let cohort = chain.post(beacon, &chain.draw_proofs(&pool, beacon)).unwrap();
    chain.now += 100 * HOUR;
    assert_eq!(change(&mut chain), Err(Error::Frozen));
    assert_eq!(chain.form(cohort), Ok(false));
    assert_eq!(change(&mut chain), Ok(()));
}

/// A secret that finds no cohort with room is a reason for a draw, however much the cohorts have together.
#[test]
fn a_secret_without_room_gets_a_new_cohort() {
    let mut chain = chain();
    let mut head: Head = chain.read(&());
    head.short = true;
    chain.write(&(), &head);
    chain.write(&(), &Capacities(vec![Capacity { cohort: 900, free: SEAT_BOND }]));
    let cohort = chain.drawn(1);
    chain.now += HOUR;
    let mut void = chain.clone();
    assert_eq!(void.form(cohort), Ok(false));
    assert!(void.read::<Head>(&()).short, "there is still no room");
    chain.now -= HOUR;
    (1..=5).for_each(|seat| chain.ready(cohort, seat).unwrap());
    assert_eq!(chain.form(cohort), Ok(true));
    assert!(!chain.read::<Head>(&()).short);
    assert_eq!(chain.start(), Err(Error::WrongState));
}

#[test]
fn draws_need_a_reason_and_room() {
    let mut chain = chain();
    let full = Capacities(vec![Capacity { cohort: 0, free: 0 }; MAX_COHORTS]);
    chain.write(&(), &full);
    assert_eq!(chain.start(), Err(Error::Full));
    for (free, result) in [(SEAT_BOND / 2, Err(Error::WrongState)), (SEAT_BOND / 2 - 1, Ok(()))] {
        chain.write(&(), &Capacities(vec![Capacity { cohort: 0, free }, Capacity { cohort: 1, free: SEAT_BOND / 2 }]));
        assert_eq!(chain.start(), result);
    }
}
