use std::collections::BTreeMap;
use std::prelude::v1::*;
use std::vec;

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use wardens_threshold::reshare::Reshare;
use wardens_threshold::{dkg, interpolate_public, Deal, KeyPackage, PublicKeyPackage, Recipients, Round};

use super::*;
use crate::anchor::{accept, activate, challenge, expire, find_fault, scope, share_keys, start_move, start_run, Past};
use crate::anchor::{Challenge, Stage};
use crate::draw;
use crate::formation::{self, seat_seed, Formation};
use crate::program::{assign, post_beacon, request_secret, Beacon, Capacities};
use crate::program::{Action, Actions, Request};
use crate::release;
use crate::summons::{answer, summon, SummonsId};
use crate::testing::{self, account, share_key, signer, Chain, HOUR, LEAST, SEAT_BOND, SOURCE};
use crate::transcript::{SignedDeal, Transcript};

const USER: AccountId = [99; 32];
const ANYONE: Caller = Caller::Account([88; 32]);
const T: usize = 3;
const N: u16 = 6;
const RELEASE: Action = Action::Release;
const DERIVE: Action = Action::Derive;

/// What a run made, as its wardens have it.
#[derive(Clone)]
struct Held {
    transcript: Transcript,
    publics: Vec<PublicKeyPackage>,
    /// By seat, then secret.
    shares: Vec<Vec<KeyPackage>>,
}

#[derive(Clone)]
struct World {
    chain: Chain,
    secrets: Vec<SecretId>,
    held: BTreeMap<(u64, u64), Held>,
    rng: ChaCha20Rng,
}

impl World {
    /// Cohort 0 holds `count` secrets. Wardens 1 to 6 have its seats, and 11 to 18 wait in the pool.
    fn new(count: u8) -> Self {
        let mut chain = Chain::new(testing::config(N, T as u16));
        (11..=18).for_each(|i| chain.register(i, 2 * LEAST).unwrap());
        chain.cohort(1..=N);
        let mut world = Self { chain, secrets: vec![], held: BTreeMap::new(), rng: ChaCha20Rng::seed_from_u64(1) };
        let new = world.request(count);
        let run = world.start(1, &new).unwrap();
        let (transcript, held) = world.generated(0, run, &new);
        world.held.insert((0, run), held);
        world.settle(0, run, &transcript);
        world
    }

    fn request(&mut self, count: u8) -> Vec<SecretId> {
        let first = self.secrets.len() as u8;
        let recipient = share_key(500).public().eighth();
        let capacities = self.chain.read::<Capacities>(&()).digest();
        let ask = |number| Request {
            actions: Actions::of(&[RELEASE, DERIVE]),
            raiser: None,
            recipient,
            value: 200,
            context: [number; 32],
            payer: USER,
            capacities,
        };
        let now = self.chain.now;
        let new: Vec<_> = (first..first + count)
            .map(|number| {
                self.chain.run(|store| request_secret(store, Caller::Account(USER), now, &ask(number))).unwrap()
            })
            .collect();
        let beacon = self.tick();
        let now = self.chain.now;
        for id in &new {
            assert!(self.chain.run(|store| assign(store, now, id, beacon)).unwrap().is_some());
        }
        self.secrets.extend(&new);
        new
    }

    /// A beacon value that counts for what waits since now.
    fn tick(&mut self) -> u64 {
        self.chain.now += 3 * HOUR;
        let now = self.chain.now;
        self.chain.run(|store| post_beacon(store, SOURCE, now, &[now as u8; 32], now)).unwrap()
    }

    /// As if seat 6 of cohort 0 had been filled again since its batch, so that a move within it has a reason.
    fn unsettle(&mut self) {
        let mut record = self.cohort(0);
        record.seats[usize::from(N) - 1].from = record.runs;
        self.chain.write(&0, &record);
    }

    fn cohort(&self, cohort: u64) -> Cohort {
        self.chain.read(&cohort)
    }

    fn secret(&self, item: usize) -> Secret {
        self.chain.read(&self.secrets[item])
    }

    fn room(&self, cohort: u64) -> Option<u128> {
        let all = self.chain.read::<Capacities>(&()).0;
        all.iter().find(|capacity| capacity.cohort == cohort).map(|capacity| capacity.free)
    }

    fn start(&mut self, seat: Seat, secrets: &[SecretId]) -> Result<u64, Error> {
        let now = self.chain.now;
        self.chain.run(|store| start_run(store, signer(seat), now, 0, secrets))
    }

    fn number(&self, cohort: u64, seat: Seat) -> u16 {
        let account = self.cohort(cohort).seats[usize::from(seat) - 1].account;
        u16::from_le_bytes(account[..2].try_into().unwrap())
    }

    /// The round of a run, as its wardens see it.
    fn round(&self, cohort: u64, run: u64) -> Round {
        let record: Run = self.chain.read(&(cohort, run));
        let keys = (1..=N).map(|seat| share_key(self.number(cohort, seat)).public()).collect();
        let config = self.chain.config();
        Round::new(self.scope(cohort, run), record.secrets, Recipients::new(config.params, keys).unwrap()).unwrap()
    }

    fn scope(&self, cohort: u64, run: u64) -> wardens_threshold::Scope {
        scope(&self.chain.config(), cohort, run, self.chain.read::<Run>(&(cohort, run)).source.as_ref())
    }

    /// `from` is the dealers' cohort.
    fn sign(&mut self, (cohort, run): (u64, u64), deals: &[Deal], from: u64) -> Vec<SignedDeal> {
        let (scope, secrets) = (self.scope(cohort, run), self.chain.read::<Run>(&(cohort, run)).secrets);
        let mut signed = Vec::new();
        for deal in deals {
            let key = share_key(self.number(from, deal.dealer));
            signed.push(SignedDeal::new(&scope, &secrets, deal.clone(), &key, &mut self.rng).unwrap());
        }
        signed
    }

    fn generated(&mut self, cohort: u64, run: u64, secrets: &[SecretId]) -> (Transcript, Held) {
        let round = self.round(cohort, run);
        let deals: Vec<_> = (1..=N).map(|seat| dkg::deal(&round, seat, &mut self.rng).unwrap()).collect();
        let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
        let publics = dkg::public_packages(&round, &qualified).unwrap();
        let shares = (1..=N)
            .map(|seat| {
                let key = share_key(self.number(cohort, seat));
                dkg::key_packages(&round, &qualified, &publics, seat, &key, &mut self.rng).unwrap().unwrap()
            })
            .collect();
        let signed = self.sign((cohort, run), &deals, cohort);
        let transcript = Transcript::new(self.chain.config().params, secrets.len(), &qualified, &signed).unwrap();
        (transcript.clone(), Held { transcript, publics, shares })
    }

    /// Starts a run that moves secrets, by their position.
    fn move_to(&mut self, by: u16, cohort: u64, source: u64, items: &[usize], dealers: &[Seat]) -> Result<u64, Error> {
        let (now, secrets) = (self.chain.now, items.iter().map(|&item| self.secrets[item]).collect::<Vec<_>>());
        self.chain.run(|store| start_move(store, signer(by), now, cohort, source, &secrets, dealers))
    }

    /// The dealers of a move deal, after `tamper` did something to the shares that they deal from.
    fn dealt(&mut self, cohort: u64, run: u64, tamper: impl Fn(&mut Vec<Vec<KeyPackage>>)) -> (Transcript, Held) {
        let source = self.chain.read::<Run>(&(cohort, run)).source.unwrap();
        let round = self.round(cohort, run);
        let place = |(run, item, _): &(u64, u16, Bytes32)| (&self.held[&(source.cohort, *run)], usize::from(*item));
        let places: Vec<_> = source.places.iter().map(place).collect();
        let old: Vec<_> = places.iter().map(|(held, item)| held.publics[*item].clone()).collect();
        let own = |seat: usize| places.iter().map(|(held, item)| held.shares[seat - 1][*item].clone()).collect();
        let mut all: Vec<Vec<_>> = source.dealers.iter().map(|seat| own(usize::from(*seat))).collect();
        tamper(&mut all);
        let reshare = Reshare::new(&round, &old, source.dealers.clone()).unwrap();
        let deals: Vec<_> = all.iter().map(|own| reshare.deal(own, &mut self.rng).unwrap()).collect();
        let qualified = reshare.qualify(&deals, &[]).unwrap();
        let publics = reshare.public_packages(&qualified).unwrap();
        let shares = (1..=N)
            .map(|seat| {
                let key = share_key(self.number(cohort, seat));
                reshare.key_packages(&qualified, &publics, seat, &key, &mut self.rng).unwrap().unwrap()
            })
            .collect();
        let signed = self.sign((cohort, run), &deals, source.cohort);
        let transcript = Transcript::new(self.chain.config().params, old.len(), &qualified, &signed).unwrap();
        (transcript.clone(), Held { transcript, publics, shares })
    }

    fn accepted(&mut self, cohort: u64, run: u64, transcript: &Transcript) {
        let now = self.chain.now;
        for seat in 1..=self.chain.config().quorum {
            let by = signer(self.number(cohort, seat));
            self.chain.run(|store| accept(store, by, now, cohort, run, &transcript.anchor())).unwrap();
        }
    }

    fn settle(&mut self, cohort: u64, run: u64, transcript: &Transcript) {
        self.accepted(cohort, run, transcript);
        assert_eq!(self.find_fault(cohort, run, transcript), None);
        self.chain.now += self.chain.config().challenge_time;
        let now = self.chain.now;
        self.chain.run(|store| activate(store, now, cohort, run)).unwrap();
    }

    /// A whole move.
    fn moved(&mut self, by: u16, cohort: u64, source: u64, items: &[usize], dealers: &[Seat]) -> u64 {
        let run = self.move_to(by, cohort, source, items, dealers).unwrap();
        let (transcript, held) = self.dealt(cohort, run, |_| ());
        self.held.insert((cohort, run), held);
        self.settle(cohort, run, &transcript);
        run
    }

    fn find_fault(&self, cohort: u64, run: u64, transcript: &Transcript) -> Option<Challenge> {
        let record: Run = self.chain.read(&(cohort, run));
        let source = record.source.as_ref();
        let other = source.filter(|source| source.cohort != cohort).map(|source| self.cohort(source.cohort));
        let keys = share_keys(run, &self.cohort(cohort), other.as_ref()).unwrap();
        let from = |source: &crate::anchor::Source| {
            let runs = self.held.iter().filter(|((held, _), _)| *held == source.cohort);
            runs.map(|((_, run), held)| (*run, &held.transcript)).collect::<BTreeMap<_, _>>()
        };
        let transcripts = source.map(from).unwrap_or_default();
        let past = source.map(|source| Past { source, transcripts: &transcripts });
        let scope = scope(&self.chain.config(), cohort, run, source);
        find_fault(&scope, &record.secrets, &keys, &transcript.anchor(), transcript, past.as_ref(), None).unwrap()
    }

    fn lose(&mut self, seat: Seat) {
        let (now, cohort) = (self.chain.now, 0);
        self.chain.run(|store| summon(store, ANYONE, now, cohort, seat, &[])).unwrap();
        self.chain.now += self.chain.config().answer_time;
        let id = SummonsId { cohort, seat, by: ANYONE.account().unwrap() };
        let (now, proof) = (self.chain.now, self.chain.proof(self.number(cohort, seat)));
        self.chain.run(|store| crate::summons::lose_seat(store, now, &id, &proof)).unwrap();
    }

    fn leave(&mut self, seat: Seat) -> Result<(), Error> {
        let by = signer(self.number(0, seat));
        self.chain.run(|store| leave(store, by, 0))
    }

    fn start_replacement(&mut self, seat: Seat) -> Result<(), Error> {
        let now = self.chain.now;
        self.chain.run(|store| formation::start_replacement(store, now, 0, seat))
    }

    fn proofs(&self, seat: Seat, beacon: u64) -> Vec<Proof> {
        let seed = seat_seed(0, seat, &self.chain.read::<Beacon>(&beacon).value);
        let others: Vec<_> = self.cohort(0).seats.iter().map(|warden| warden.account).collect();
        draw::prove_other(&self.chain.pool(), &seed, &others).unwrap()
    }

    fn post(&mut self, beacon: u64, proofs: &[Proof]) -> Result<AccountId, Error> {
        let drawn = proofs.last().and_then(|proof| proof.leaf).unwrap().warden;
        let next = u16::from_le_bytes(drawn[..2].try_into().unwrap());
        let (now, place) = (self.chain.now, self.chain.proof(next));
        self.chain.run(|store| formation::replace(store, now, beacon, proofs, &place))
    }

    /// Another warden takes the seat. Returns its number.
    fn replace(&mut self, seat: Seat) -> u16 {
        self.start_replacement(seat).unwrap();
        let beacon = self.tick();
        let proofs = self.proofs(seat, beacon);
        let drawn = self.post(beacon, &proofs).unwrap();
        let next = self.number(0, seat);
        assert_eq!(drawn, account(next));
        next
    }

    /// Enough seats are lost for the cohort to close.
    fn close(&mut self) {
        for seat in [4, 5] {
            self.lose(seat);
        }
        assert_eq!(self.cohort(0).phase, Phase::Closed);
    }

    fn succeed(&mut self, cohort: u64) -> Result<(), Error> {
        let now = self.chain.now;
        self.chain.run(|store| succeed(store, now, cohort))
    }

    fn heir(&mut self, cohort: u64) -> Option<u64> {
        self.succeed(cohort).unwrap();
        let beacon = self.tick();
        let now = self.chain.now;
        self.chain.run(|store| find_heir(store, now, cohort, beacon)).unwrap()
    }

    fn raise(&mut self, item: usize, action: Action) -> u64 {
        let (now, id) = (self.chain.now, self.secrets[item]);
        let point = (action == DERIVE).then(|| share_key(600).public().eighth());
        self.chain.run(|store| release::raise(store, Caller::Account(USER), now, &id, action, point, USER)).unwrap()
    }

    /// These seats of whoever had them at the event's run give their shares.
    fn give(&mut self, event: u64, by: &[(Seat, u16)]) {
        let record: Event = self.chain.read(&event);
        let held = &self.held[&(record.cohort, record.run)];
        let (item, config) = (usize::from(record.item), self.chain.config());
        let recipient = Point::from_vetted(record.point).unwrap();
        let scope = release::scope(&config, event, &record);
        let release =
            wardens_threshold::release::Release::new(scope, record.secret, &held.publics[item], recipient).unwrap();
        for &(seat, warden) in by {
            let key = &self.held[&(record.cohort, record.run)].shares[usize::from(seat) - 1][item];
            let given = release::Given::Share(release.contribute(key, &mut self.rng).unwrap());
            let now = self.chain.now;
            self.chain.run(|store| release::give(store, signer(warden), now, event, &given, None)).unwrap();
        }
    }

    fn complete(&mut self, event: u64, seats: &[Seat]) -> Result<(), Error> {
        let now = self.chain.now;
        self.chain.run(|store| release::complete(store, now, event, seats))
    }

    fn take_bond(&mut self, warden: u16, cohort: u64, seat: Seat) -> Result<(), Error> {
        let now = self.chain.now;
        let proof = self.chain.proof(warden);
        self.chain.run(|store| take_bond(store, signer(warden), now, cohort, seat, &proof))
    }

    fn leak(&mut self, by: Caller, proven_by: AccountId, leaked: Leaked, share: &KeyPackage) -> Result<(), Error> {
        let question = leak_question(&self.chain.config(), &leaked, &proven_by);
        let id = self.chain.read::<Run>(&(leaked.cohort, leaked.run)).secrets[usize::from(leaked.item)];
        let proof = possession::prove(&question, &[(id, share)], &mut self.rng);
        let held = &self.held[&(leaked.cohort, leaked.run)].transcript;
        let piece = held.piece(Leaf::Share(leaked.item, leaked.seat)).unwrap();
        self.chain.run(|store| super::leak(store, by, &leaked, &piece, &proof))
    }
}

fn key_of(state: State) -> Bytes32 {
    let State::Active { key, .. } = state else { std::panic!("{state:?}") };
    key
}

/// Invariant 8: a secret's key stays when its wardens change, and the shares of before are worth nothing after.
#[test]
fn a_lost_seat_is_filled_again_and_old_shares_die() {
    let mut world = World::new(2);
    let before = [world.secret(0), world.secret(1)].map(|secret| key_of(secret.state));
    assert_eq!(world.start_replacement(2), Err(Error::WrongState), "its warden is there");
    world.lose(2);
    let next = world.replace(2);
    assert!((11..=18).contains(&next));
    let cohort = world.cohort(0);
    assert_eq!((cohort.phase, cohort.former.len()), (Phase::Open, 1));
    assert_eq!((cohort.seats[1].from, cohort.seats[1].bond), (1, SEAT_BOND));
    assert_eq!((cohort.former[0].until, cohort.former[0].warden.account), (1, account(2)));
    assert!(!cohort.settled());
    // It has no shares yet, so it cannot deal, and need not show any.
    assert_eq!(world.move_to(1, 0, 0, &[0, 1], &[1, 2, 3]), Err(Error::WrongState));
    let (now, secret) = (world.chain.now, world.secrets[0]);
    let asked = world.chain.run(|store| summon(store, ANYONE, now, 0, 2, &[secret]));
    assert_eq!(asked, Err(Error::WrongState));

    let run = world.moved(1, 0, 0, &[1, 0], &[1, 3, 4]);
    let cohort = world.cohort(0);
    assert!(cohort.settled());
    assert_eq!(cohort.batches, vec![crate::cohort::Batch { run, secrets: 2, events: 0 }]);
    for (item, place) in [(0, 1), (1, 0)] {
        assert_eq!(world.secret(item).state, State::Active { cohort: 0, run, item: place, key: before[item] });
    }
    // Shares of one kind find the key. With one from before among them they do not.
    let (old, new) = (&world.held[&(0, 0)], &world.held[&(0, run)]);
    let public = interpolate_public(&new.publics[1], &[2, 5, 6]).unwrap();
    assert_eq!(*public.as_bytes(), before[0]);
    let mut mixed = new.publics[1].verifying_shares().clone();
    let (seat, share) = old.publics[0].verifying_shares().iter().next().unwrap();
    assert_ne!(mixed.insert(*seat, *share), Some(*share));
    let mixed = PublicKeyPackage::new(mixed, *new.publics[1].verifying_key(), Some(T as u16));
    assert_ne!(*interpolate_public(&mixed, &[1, 2, 3]).unwrap().as_bytes(), before[0]);

    // The new warden serves a release.
    let event = world.raise(0, RELEASE);
    world.give(event, &[(1, 1), (2, next), (3, 3)]);
    world.chain.now += world.chain.config().challenge_time;
    world.complete(event, &[1, 2, 3]).unwrap();
}

/// The draw passes over wardens that have a seat, and counts for the seat and the beacon value that it was made for.
#[test]
fn only_the_warden_drawn_takes_a_seat() {
    let mut world = World::new(1);
    // Wardens of the cohort are in the pool too.
    for i in [1, 3, 4, 5, 6] {
        let (caller, now, amount) = (signer(i), world.chain.now, 200 * LEAST);
        let proof = world.chain.proof(i);
        world.chain.run(|store| bond::add(store, caller, now, amount, &proof)).unwrap();
    }
    world.lose(2);
    world.start_replacement(2).unwrap();
    assert_eq!(world.start_replacement(2), Err(Error::WrongState));
    let early = world.chain.clone();
    let beacon = world.tick();
    let proofs = world.proofs(2, beacon);
    assert!(proofs.len() > 1, "wardens of the cohort come up first: {}", proofs.len());
    let newcomer = proofs.last().unwrap().clone();
    assert_eq!(world.post(beacon, &[newcomer]), Err(Error::WrongDraw));
    assert_eq!(world.post(beacon, &proofs[1..]), Err(Error::WrongDraw));
    let twice: Vec<_> = proofs.iter().chain(proofs.last()).cloned().collect();
    assert_eq!(world.post(beacon, &twice), Err(Error::WrongDraw));
    let late = world.clone();
    let next = world.post(beacon, &proofs).unwrap();
    assert!(world.cohort(0).seats.iter().filter(|warden| warden.account == next).count() == 1);
    assert_eq!(world.chain.read::<Formation>(&()), Formation::None);
    assert_eq!(world.post(beacon, &proofs), Err(Error::WrongState));

    // A draw that nobody finishes can be started over, and the old one is void.
    let mut world = late;
    world.chain.now = early.now + world.chain.config().draw_time;
    assert_eq!(world.post(beacon, &proofs), Err(Error::WrongState));
    world.start_replacement(2).unwrap();
    assert_eq!(world.post(beacon, &proofs), Err(Error::WrongBeacon));
}

/// A warden that leaves has its duties until another has its seat, and its bond once nothing depends on it.
#[test]
fn a_warden_leaves_and_gets_its_bond_back() {
    let mut world = World::new(1);
    let outsider = signer(11);
    assert_eq!(world.chain.run(|store| leave(store, outsider, 0)), Err(Error::Forbidden));
    world.leave(6).unwrap();
    assert_eq!(world.leave(6), Err(Error::Exists));
    assert_eq!(world.take_bond(6, 0, 6), Err(Error::WrongState));
    // An event from its time.
    let event = world.raise(0, DERIVE);
    let next = world.replace(6);
    assert_eq!(world.take_bond(6, 0, 6), Err(Error::WrongState), "the secret is still on its shares");
    world.moved(2, 0, 0, &[0], &[1, 2, 3]);
    assert_eq!(world.take_bond(6, 0, 6), Err(Error::WrongState), "the event is");
    assert_eq!(world.leave(5), Ok(()));
    assert_eq!(world.start_replacement(5), Err(Error::WrongState), "one at a time");

    // Seat 6's warden of then gives the part. The one of now owes none, and cannot.
    let record: Event = world.chain.read(&event);
    let held = world.held[&(0, 0)].clone();
    let base = Point::from_vetted(record.point).unwrap();
    let scope = release::scope(&world.chain.config(), event, &record);
    let derivation = wardens_threshold::derive::Derivation::new(scope, record.secret, &held.publics[0], base).unwrap();
    for (seat, warden) in [(1, 1), (2, 2), (6, 6)] {
        let part = derivation.part(&held.shares[seat - 1][0], &mut world.rng).unwrap();
        let (given, piece) = (release::Given::Part(part), held.transcript.piece(Leaf::Share(0, seat as Seat)));
        let now = world.chain.now;
        let mut give =
            |by| world.chain.run(|store| release::give(store, signer(by), now, event, &given, piece.as_ref()));
        if seat == 6 {
            assert_eq!(give(next), Err(Error::Forbidden));
        }
        give(warden).unwrap();
    }
    world.complete(event, &[1, 2, 6]).unwrap();

    assert_eq!(world.take_bond(next, 0, 6), Err(Error::WrongState));
    assert_eq!(world.take_bond(5, 0, 6), Err(Error::Forbidden));
    let had = world.chain.registration(6).bond;
    world.take_bond(6, 0, 6).unwrap();
    assert_eq!(world.chain.registration(6).bond, had, "some time passes first");
    world.chain.now += world.chain.config().unbonding_time - 1;
    assert_eq!(world.take_bond(6, 0, 6), Err(Error::WrongState));
    world.chain.now += 1;
    world.take_bond(6, 0, 6).unwrap();
    assert_eq!(world.chain.registration(6).bond, had + SEAT_BOND);
    assert_eq!(world.take_bond(6, 0, 6), Err(Error::Forbidden));
    world.start_replacement(5).unwrap();
}

/// A warden that did not give its part in time pays only for a seat that it still has.
#[test]
fn whoever_comes_after_an_event_does_not_owe_it() {
    let mut world = World::new(1);
    world.leave(6).unwrap();
    let event = world.raise(0, RELEASE);
    world.replace(6);
    world.chain.now += 10 * HOUR;
    let (now, proof) = (world.chain.now, world.chain.proof(world.number(0, 6)));
    let missed = world.chain.run(|store| release::miss(store, ANYONE, now, event, 6, &proof));
    assert_eq!(missed, Err(Error::WrongState));
    let proof = world.chain.proof(5);
    world.chain.run(|store| release::miss(store, ANYONE, now, event, 5, &proof)).unwrap();
}

/// Invariant 9: a closed cohort's secrets go to one that a beacon value finds, with their keys, and nobody chooses it.
#[test]
fn a_closed_cohort_hands_its_secrets_over() {
    let mut world = World::new(3);
    let keys: Vec<_> = (0..3).map(|item| key_of(world.secret(item).state)).collect();
    let heir = world.chain.cohort(21..=20 + N);
    assert_eq!(world.succeed(0), Err(Error::WrongState), "it is open");
    world.close();
    assert_eq!(world.move_to(1, heir, 0, &[0, 1, 2], &[1, 2, 3]), Err(Error::WrongState), "not drawn");
    assert_eq!(world.heir(0), Some(heir));
    assert_eq!(world.succeed(0), Err(Error::WrongState), "it has an heir");
    assert_eq!(world.room(0), None);
    let held = world.cohort(0).held;
    assert_eq!(world.room(heir), Some(SEAT_BOND - held));

    // A secret released on the way leaves its room to others.
    let event = world.raise(2, RELEASE);
    world.give(event, &[(1, 1), (2, 2), (3, 3)]);
    assert_eq!(world.move_to(21, heir, 0, &[0, 1, 2], &[1, 2, 3]), Err(Error::Forbidden), "its wardens start it");
    assert_eq!(world.move_to(4, heir, 0, &[0, 1, 2], &[1, 2, 3]), Err(Error::Forbidden), "not one that lost its seat");
    // Those still have their shares, though, and may deal.
    let run = world.move_to(2, heir, 0, &[0, 1, 2], &[2, 3, 4]).unwrap();
    let (transcript, made) = world.dealt(heir, run, |_| ());
    world.held.insert((heir, run), made);
    world.accepted(heir, run, &transcript);
    world.chain.now += world.chain.config().challenge_time;
    world.complete(event, &[1, 2, 3]).unwrap();
    let left = world.cohort(0).held;
    assert_eq!(world.room(heir), Some(SEAT_BOND - left));
    let now = world.chain.now;
    world.chain.run(|store| activate(store, now, heir, run)).unwrap();
    for (item, key) in keys.iter().enumerate().take(2) {
        assert_eq!(world.secret(item).state, State::Active { cohort: heir, run, item: item as u16, key: *key });
    }
    assert_eq!(world.secret(2).state, State::Over { cohort: 0, run: 0, item: 2, key: keys[2] });
    let (old, new) = (world.cohort(0), world.cohort(heir));
    assert_eq!((old.held, old.batches.len(), new.held), (0, 0, left));
    assert_eq!(world.room(heir), Some(SEAT_BOND - left));

    // Its wardens are free, and the heir serves the rest.
    for (i, seat) in [(1, 1), (4, 4)] {
        world.take_bond(i, 0, seat).unwrap();
    }
    world.chain.now += world.chain.config().unbonding_time;
    for (i, seat) in [(1, 1), (4, 4)] {
        let had = world.chain.registration(i).bond;
        world.take_bond(i, 0, seat).unwrap();
        assert_eq!(world.chain.registration(i).bond, had + SEAT_BOND);
    }
    let event = world.raise(0, RELEASE);
    world.give(event, &[(2, 22), (5, 25), (6, 26)]);
    world.chain.now += world.chain.config().challenge_time;
    world.complete(event, &[2, 5, 6]).unwrap();
}

/// If no cohort has room, the secrets wait for a new one. If the heir closes, there is another.
#[test]
fn a_cohort_finds_another_heir() {
    let mut world = World::new(2);
    world.close();
    assert_eq!(world.heir(0), None);
    assert!(world.chain.read::<Head>(&()).short);
    let first = world.chain.cohort(21..=20 + N);
    // It waits since then, by capacities of then, so the next value finds none, and the one after finds this.
    let find = |world: &mut World| {
        let beacon = world.tick();
        let now = world.chain.now;
        world.chain.run(|store| find_heir(store, now, 0, beacon)).unwrap()
    };
    assert_eq!(find(&mut world), None);
    assert_eq!(find(&mut world), Some(first));
    let mut record = world.cohort(first);
    record.close();
    world.chain.write(&first, &record);
    let second = world.chain.cohort(31..=30 + N);
    assert_eq!(world.move_to(1, first, 0, &[0, 1], &[1, 2, 3]), Err(Error::WrongState));
    // The first is still on the list, and a closed cohort takes nothing.
    assert_eq!(world.heir(0), Some(second));
    world.moved(1, second, 0, &[0, 1], &[1, 2, 3]);
    assert_eq!(world.cohort(0).heirs.len(), 2);
}

/// A run that moves secrets and comes to nothing leaves them where they are.
#[test]
fn a_move_that_fails_changes_nothing() {
    let mut world = World::new(2);
    world.unsettle();
    let before = world.cohort(0);
    for dealers in [vec![1, 2], vec![2, 1, 3], vec![1, 1, 2], vec![1, 2, 7]] {
        assert!(world.move_to(1, 0, 0, &[0], &dealers).is_err());
    }
    assert_eq!(world.move_to(1, 0, 0, &[0, 0], &[1, 2, 3]), Err(Error::Invalid));
    for seat in 1..=N {
        let run = world.move_to(seat, 0, 0, &[0, 1], &[1, 2, 3]).unwrap();
        assert_eq!(world.move_to(6, 0, 0, &[0, 1], &[1, 2, 3]), Err(Error::WrongState), "one run at a time");
        world.chain.now += world.chain.config().run_time;
        let now = world.chain.now;
        world.chain.run(|store| expire(store, now, 0, run)).unwrap();
        if seat < N {
            assert_eq!(world.move_to(seat, 0, 0, &[0, 1], &[1, 2, 3]), Err(Error::WrongState), "the others' turn");
        }
    }
    assert_eq!(world.cohort(0), Cohort { runs: before.runs + u64::from(N), ..before });
    world.moved(1, 0, 0, &[0, 1], &[1, 2, 3]);
}

/// A move keeps the keys: LEZ takes no anchor with others, and no dealers but those that the run names.
#[test]
fn a_move_cannot_change_a_key() {
    let mut world = World::new(2);
    world.unsettle();
    let run = world.move_to(1, 0, 0, &[0, 1], &[1, 2, 3]).unwrap();
    let (transcript, _) = world.dealt(0, run, |_| ());
    let (anchor, now) = (transcript.anchor(), world.chain.now);
    let mut keys = anchor.clone();
    keys.keys.swap(0, 1);
    let dealers = crate::transcript::Anchor { dealers: vec![1, 2, 4], ..anchor.clone() };
    let fewer = crate::transcript::Anchor { keys: anchor.keys[..1].to_vec(), ..anchor.clone() };
    for wrong in [keys, dealers, fewer] {
        let result = world.chain.run(|store| accept(store, signer(1), now, 0, run, &wrong));
        assert_eq!(result, Err(Error::Invalid));
    }
}

/// Dealers that make up a constant term between them keep the sum, and so the key, but are found out: whoever accepted
/// that pays.
#[test]
fn a_dealer_must_deal_its_own_share() {
    let mut world = World::new(2);
    world.unsettle();
    let run = world.move_to(1, 0, 0, &[0, 1], &[1, 2, 3]).unwrap();
    let (mut transcript, _) = world.dealt(0, run, |_| ());
    // Dealers 1 and 2 swap their first commitments for secret 0, and sign that.
    let dealt = |transcript: &Transcript, dealer: usize| {
        crate::transcript::Dealt::try_from_slice(&transcript.pieces[3 + dealer]).unwrap()
    };
    let (mut first, mut second) = (dealt(&transcript, 0), dealt(&transcript, 1));
    core::mem::swap(&mut first.commitments[0], &mut second.commitments[0]);
    let source = world.chain.read::<Run>(&(0, run)).source;
    let scope = scope(&world.chain.config(), 0, run, source.as_ref());
    for (dealer, dealt) in [(0, &mut first), (1, &mut second)] {
        let header = crate::transcript::Header::try_from_slice(&transcript.pieces[dealer]).unwrap();
        let message = crate::transcript::signed(&scope, header.dealer, &world.secrets[0], &header.key, dealt);
        dealt.signature = wardens_threshold::share_key::sign(&message, &share_key(header.dealer), &mut world.rng);
        transcript.pieces[3 + dealer] = borsh::to_vec(dealt).unwrap();
    }
    world.accepted(0, run, &transcript);
    let fault = world.find_fault(0, run, &transcript).unwrap();
    assert!(matches!(fault, Challenge::Moved { secret: 0, dealer: 0, .. }), "{fault:?}");
    let now = world.chain.now;
    // Not with another seat's share, nor one of the other secret.
    let Challenge::Moved { secret, dealer, dealt, .. } = fault.clone() else { unreachable!() };
    for leaf in [Leaf::Share(0, 2), Leaf::Share(1, 1)] {
        let share = world.held[&(0, 0)].transcript.piece(leaf).unwrap();
        let other = Challenge::Moved { secret, dealer, dealt: dealt.clone(), share };
        let result = world.chain.run(|store| challenge(store, ANYONE, now, 0, run, &other));
        assert_eq!(result, Err(Error::Unfounded));
    }
    let guilty = world.chain.run(|store| challenge(store, ANYONE, now, 0, run, &fault)).unwrap();
    assert_eq!(guilty, vec![1, 2, 3, 4]);
    let cohort = world.cohort(0);
    assert_eq!(cohort.phase, Phase::Closed);
    assert!(matches!(world.secret(0).state, State::Active { run: 0, .. }), "the secrets are where they were");
}

/// A sound move stands against the same challenges.
#[test]
fn a_sound_move_stands() {
    let mut world = World::new(2);
    world.unsettle();
    let run = world.move_to(1, 0, 0, &[1, 0], &[2, 3, 5]).unwrap();
    let (transcript, _) = world.dealt(0, run, |_| ());
    world.accepted(0, run, &transcript);
    let now = world.chain.now;
    for dealer in 0..3 {
        for secret in 0..2 {
            let dealt = transcript.piece(Leaf::Dealt(secret, dealer)).unwrap();
            let mut all = vec![Challenge::Constant { secret, dealer, dealt: dealt.clone() }];
            for item in 0..2 {
                for seat in 1..=N {
                    let share = world.held[&(0, 0)].transcript.piece(Leaf::Share(item, seat)).unwrap();
                    all.push(Challenge::Moved { secret, dealer, dealt: dealt.clone(), share });
                }
            }
            for with in all {
                let result = world.chain.run(|store| challenge(store, ANYONE, now, 0, run, &with));
                assert_eq!(result, Err(Error::Unfounded));
            }
        }
    }
    assert!(matches!(world.chain.read::<Run>(&(0, run)).stage, Stage::Anchored { .. }));
}

/// In a handover the dealers answer with the bonds of the old cohort, and those who accept with theirs in the new.
#[test]
fn both_cohorts_answer_for_a_handover() {
    let mut world = World::new(1);
    let heir = world.chain.cohort(21..=20 + N);
    world.close();
    world.heir(0);
    let run = world.move_to(1, heir, 0, &[0], &[1, 2, 3]).unwrap();
    let round = world.round(heir, run);
    let held = world.held[&(0, 0)].clone();
    let reshare = Reshare::new(&round, &held.publics, vec![1, 2, 3]).unwrap();
    let mut deals: Vec<_> = (0..3).map(|dealer| reshare.deal(&held.shares[dealer], &mut world.rng).unwrap()).collect();
    // Seat 2 of the old cohort cheats seat 6 of the new one, which was away.
    deals[1].secrets[0].shares[5].0 += curve25519_dalek::Scalar::ONE;
    let qualified = reshare.qualify(&deals, &[]).unwrap();
    let signed = world.sign((heir, run), &deals, 0);
    let transcript = Transcript::new(world.chain.config().params, 1, &qualified, &signed).unwrap();
    world.accepted(heir, run, &transcript);
    let complaint = round.complaints(&qualified, 6, &share_key(26), &mut world.rng).unwrap()[0];
    let fault = Challenge::Share {
        secret: 0,
        dealer: 1,
        seat: 6,
        header: transcript.piece(Leaf::Header(1)).unwrap(),
        dealt: transcript.piece(Leaf::Dealt(0, 1)).unwrap(),
        shares: deals[1].secrets[0].shares.clone(),
        opening: complaint.opening,
    };
    let now = world.chain.now;
    assert_eq!(world.chain.run(|store| challenge(store, ANYONE, now, heir, run, &fault)), Ok(vec![2]));
    let (old, new) = (world.cohort(0), world.cohort(heir));
    assert_eq!((old.seats[1].standing, old.seats[1].bond), (Standing::Excluded, old.held));
    assert!(new.seats.iter().all(|warden| warden.standing == Standing::Seated));
    assert_eq!((new.phase, new.busy), (Phase::Open, false), "the new cohort is not at fault");
    // Again without it.
    world.moved(1, heir, 0, &[0], &[1, 3, 4]);
    assert_eq!(world.cohort(0).seats[1].bond, 0, "nor does anything need what was left of its bond");
}

/// Whoever has a warden's share gets its bond, so wardens cannot trust each other with theirs.
#[test]
fn a_share_that_got_out_costs_the_bond() {
    let mut world = World::new(2);
    let leaked = Leaked { cohort: 0, run: 0, item: 1, seat: 3 };
    let share = world.held[&(0, 0)].shares[2][1].clone();
    let finder = ANYONE.account().unwrap();
    let other = world.held[&(0, 0)].shares[3][1].clone();
    assert_eq!(world.leak(ANYONE, finder, leaked, &other), Err(Error::Invalid));
    assert_eq!(world.leak(signer(11), finder, leaked, &share), Err(Error::Invalid), "a proof seen in the pool");
    // The recipient of a release has them all.
    let mut released = world.clone();
    released.raise(1, RELEASE);
    assert_eq!(released.leak(ANYONE, finder, leaked, &share), Err(Error::WrongState));
    // A derived value gives nobody a share.
    world.raise(1, DERIVE);
    world.leak(ANYONE, finder, leaked, &share).unwrap();
    assert_eq!(world.chain.paid, vec![Payment::Out { to: finder, amount: SEAT_BOND }]);
    let cohort = world.cohort(0);
    assert_eq!((cohort.seats[2].standing, cohort.seats[2].bond), (Standing::Excluded, 0));
    assert_eq!(cohort.phase, Phase::Closed);
    assert_eq!(world.leak(ANYONE, finder, leaked, &share), Err(Error::WrongState), "once");
}

/// Shares that a warden kept from its time still cost it its bond, while that is there. The cohort goes on.
#[test]
fn a_former_warden_answers_for_its_old_shares() {
    let mut world = World::new(1);
    world.leave(6).unwrap();
    world.replace(6);
    world.moved(1, 0, 0, &[0], &[1, 2, 3]);
    world.take_bond(6, 0, 6).unwrap();
    let leaked = Leaked { cohort: 0, run: 0, item: 0, seat: 6 };
    let share = world.held[&(0, 0)].shares[5][0].clone();
    world.leak(ANYONE, ANYONE.account().unwrap(), leaked, &share).unwrap();
    let cohort = world.cohort(0);
    assert_eq!((cohort.phase, cohort.seats[5].standing), (Phase::Open, Standing::Seated));
    assert_eq!((cohort.former[0].warden.bond, cohort.former[0].warden.standing), (0, Standing::Excluded));
    world.chain.now += world.chain.config().unbonding_time;
    assert!(world.take_bond(6, 0, 6).is_err());
}

/// Many batches become one.
#[test]
fn batches_are_put_together() {
    let mut world = World::new(1);
    let new = world.request(2);
    let run = world.start(2, &new).unwrap();
    let (transcript, held) = world.generated(0, run, &new);
    world.held.insert((0, run), held);
    world.settle(0, run, &transcript);
    assert_eq!(world.cohort(0).batches.len(), 2);
    let run = world.moved(1, 0, 0, &[2, 0, 1], &[4, 5, 6]);
    assert_eq!(world.cohort(0).batches, vec![crate::cohort::Batch { run, secrets: 3, events: 0 }]);
}

#[test]
fn a_summons_is_still_for_what_a_warden_has() {
    let mut world = World::new(1);
    world.lose(2);
    let next = world.replace(2);
    let run = world.moved(1, 0, 0, &[0], &[1, 3, 4]);
    let (now, secret) = (world.chain.now, world.secrets[0]);
    world.chain.run(|store| summon(store, ANYONE, now, 0, 2, &[secret])).unwrap();
    let id = SummonsId { cohort: 0, seat: 2, by: ANYONE.account().unwrap() };
    let question = crate::summons::question(&world.chain.config(), &id, now);
    let held = world.held[&(0, run)].clone();
    let proof = possession::prove(&question, &[(secret, &held.shares[1][0])], &mut world.rng);
    let with = crate::summons::Answer { shares: vec![held.transcript.piece(Leaf::Share(0, 2)).unwrap()], proof };
    world.chain.run(|store| answer(store, signer(next), now, &id, Some(&with))).unwrap();
}

/// A summons is for the warden that had the seat then.
#[test]
fn a_successor_does_not_answer_for_its_predecessor() {
    let mut world = World::new(1);
    let now = world.chain.now;
    for by in [70, 71] {
        world.chain.run(|store| summon(store, signer(by), now, 0, 2, &[])).unwrap();
    }
    world.chain.now += world.chain.config().answer_time;
    let id = |by| SummonsId { cohort: 0, seat: 2, by: account(by) };
    let (now, proof) = (world.chain.now, world.chain.proof(2));
    world.chain.run(|store| crate::summons::lose_seat(store, now, &id(70), &proof)).unwrap();
    let next = world.replace(2);
    let (now, proof) = (world.chain.now, world.chain.proof(next));
    let answered = world.chain.run(|store| answer(store, signer(next), now, &id(71), None));
    assert_eq!(answered, Err(Error::WrongState));
    world.chain.run(|store| crate::summons::lose_seat(store, now, &id(71), &proof)).unwrap();
    assert_eq!(world.chain.paid, vec![Payment::Out { to: account(71), amount: world.chain.config().summons_fee }]);
    assert_eq!(world.cohort(0).seats[1].standing, Standing::Seated);
}

/// What wardens keep of a run after its shares are gone is enough to make its transcript, and to find any fault in it.
#[test]
fn rows_make_the_transcript() {
    let mut world = World::new(2);
    world.unsettle();
    let run = world.move_to(1, 0, 0, &[0, 1], &[1, 2, 4]).unwrap();
    let (transcript, held) = world.dealt(0, run, |_| ());
    let row = |dealer: usize| crate::transcript::Row {
        header: crate::transcript::Header::try_from_slice(&transcript.pieces[dealer]).unwrap(),
        dealt: (0..2)
            .map(|item| crate::transcript::Dealt::try_from_slice(&transcript.pieces[3 + 3 * item + dealer]).unwrap())
            .collect(),
    };
    let rows: Vec<_> = (0..3).map(row).collect();
    let params = world.chain.config().params;
    assert_eq!(Transcript::from_rows(params, 2, &rows), Some(transcript.clone()));
    assert_eq!(Transcript::from_rows(params, 3, &rows), None);
    for (item, publics) in held.publics.iter().enumerate() {
        assert_eq!(transcript.publics(item), Some(publics.clone()));
    }
    assert_eq!(transcript.publics(2), None);
    let mut short = rows.clone();
    short[1].dealt[0].commitments.pop();
    assert_eq!(Transcript::from_rows(params, 2, &short), None);
}

/// A move within a cohort takes whole batches, and only to deal them to a seat filled again, or to merge them: any warden
/// can start one, and the cohort does nothing else meanwhile.
#[test]
fn a_move_within_a_cohort_has_a_reason() {
    let mut world = World::new(2);
    assert_eq!(world.move_to(1, 0, 0, &[0, 1], &[1, 2, 3]), Err(Error::Invalid), "nothing to repair");
    let more = world.request(2);
    let run = world.start(1, &more).unwrap();
    let (transcript, held) = world.generated(0, run, &more);
    world.held.insert((0, run), held);
    world.settle(0, run, &transcript);
    assert_eq!(world.move_to(1, 0, 0, &[0, 2], &[1, 2, 3]), Err(Error::Invalid), "part of each batch");
    world.moved(1, 0, 0, &[0, 1, 2, 3], &[1, 2, 3]);
    assert_eq!(world.cohort(0).batches.len(), 1, "merged");
    world.unsettle();
    assert_eq!(world.move_to(1, 0, 0, &[0], &[1, 2, 3]), Err(Error::Invalid), "part of the batch");
    world.moved(1, 0, 0, &[0, 1, 2, 3], &[1, 2, 3]);
}

/// While a run of a closed cohort could still make secrets, or move them, it finds no heir; and while it hands over to one,
/// nothing else moves its secrets.
#[test]
fn one_move_of_a_closed_cohorts_secrets_at_a_time() {
    let mut world = World::new(2);
    let more = world.request(1);
    let run = world.start(1, &more).unwrap();
    world.close();
    assert_eq!(world.succeed(0), Err(Error::WrongState), "a run is under way");
    world.chain.now += world.chain.config().run_time;
    let now = world.chain.now;
    world.chain.run(|store| expire(store, now, 0, run)).unwrap();
    let first = world.chain.cohort(21..=20 + N);
    assert_eq!(world.heir(0), Some(first));
    // Seat 1 started the run that came to nothing.
    let run = world.move_to(2, first, 0, &[0, 1], &[1, 2, 3]).unwrap();
    assert!(world.cohort(0).busy, "lent");
    assert_eq!(world.succeed(0), Err(Error::WrongState), "the move to the heir is under way");
    let mut record = world.cohort(first);
    record.close();
    world.chain.write(&first, &record);
    assert_eq!(world.succeed(0), Err(Error::WrongState), "the heir closed, but the move is still under way");
    world.chain.now += world.chain.config().run_time;
    let now = world.chain.now;
    world.chain.run(|store| expire(store, now, first, run)).unwrap();
    assert!(!world.cohort(0).busy);
    world.succeed(0).unwrap();
}

impl World {
    /// Secret `item` of `run`, put together from the shares of seats 1 to `t`.
    fn whole(&self, run: u64, item: usize) -> curve25519_dalek::Scalar {
        use curve25519_dalek::Scalar;
        let seats: Vec<Scalar> = (1..=T as u64).map(Scalar::from).collect();
        let shares = &self.held[&(0, run)].shares;
        seats.iter().enumerate().fold(Scalar::ZERO, |sum, (i, x)| {
            let others = seats.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, y)| y);
            let lambda = others.fold(Scalar::ONE, |product, y| product * y * (y - x).invert());
            sum + lambda * shares[i][item].signing_share().to_scalar()
        })
    }

    fn report(
        &mut self,
        by: Caller,
        proven_by: AccountId,
        item: usize,
        s: &curve25519_dalek::Scalar,
    ) -> Result<(), Error> {
        let (now, id) = (self.chain.now, self.secrets[item]);
        let question = misuse_question(&self.chain.config(), &id, &proven_by);
        let proof = possession::prove_whole(&question, &id, s, &mut self.rng);
        self.chain.run(|store| report_misuse(store, by, now, &id, &proof))
    }
}

/// Whoever has a secret that was never released shows that it got out: every seat that had its shares pays what the
/// secret reserves, mostly to whoever paid for it. Nobody can use another's proof, or show a released secret.
#[test]
fn a_secret_that_got_out_costs_its_cohort() {
    let mut world = World::new(2);
    let mut head: Head = world.chain.read(&());
    head.config.leak_reward = 25;
    world.chain.write(&(), &head);
    let s = world.whole(0, 0);
    let State::Active { key, .. } = world.secret(0).state else { std::panic!("not active") };
    let base = curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    assert_eq!((s * base).compress().to_bytes(), key, "the secret, put together");
    let finder = [42; 32];
    let finder_caller = Caller::Account(finder);
    assert_eq!(world.report(ANYONE, finder, 0, &s), Err(Error::Invalid), "a proof seen elsewhere");
    assert_eq!(world.report(finder_caller, finder, 0, &world.whole(0, 1)), Err(Error::Invalid), "another secret");
    let mut released = world.clone();
    released.raise(0, RELEASE);
    assert_eq!(released.report(finder_caller, finder, 0, &s), Err(Error::WrongState), "its recipient has it");

    let before = world.cohort(0);
    let reserved = world.secret(0).reservation;
    world.report(finder_caller, finder, 0, &s).unwrap();
    let taken = reserved * u128::from(N);
    let reward = taken / 4;
    let paid = vec![Payment::Out { to: finder, amount: reward }, Payment::Out { to: USER, amount: taken - reward }];
    assert_eq!(world.chain.paid, paid);
    let after = world.cohort(0);
    assert_eq!(after.phase, Phase::Closed);
    for (old, new) in before.seats.iter().zip(&after.seats) {
        assert_eq!((new.bond, new.standing), (old.bond - reserved, old.standing));
    }
    assert_eq!(after.held, before.held - reserved);
    assert!(matches!(world.secret(0).state, State::Over { .. }));
    assert_eq!(world.report(finder_caller, finder, 0, &s), Err(Error::WrongState), "once");
}

/// A seat excluded for a wrong share of one secret has no bond for another that is being made, so that one is not made.
#[test]
fn a_run_makes_nothing_once_a_seat_is_excluded() {
    use wardens_threshold::WireScalar;
    let mut world = World::new(1);
    let new = world.request(1);
    let run = world.start(2, &new).unwrap();
    let (transcript, _) = world.generated(0, run, &new);
    world.accepted(0, run, &transcript);

    let event = world.raise(0, RELEASE);
    let record: Event = world.chain.read(&event);
    let (held, config, now) = (&world.held[&(0, 0)], world.chain.config(), world.chain.now);
    let scope = release::scope(&config, event, &record);
    let recipient = Point::from_vetted(record.point).unwrap();
    let release = wardens_threshold::release::Release::new(scope, record.secret, &held.publics[0], recipient).unwrap();
    let mut wrong = release.contribute(&held.shares[0][0], &mut world.rng).unwrap();
    wrong.share = WireScalar(wrong.share.0 + wrong.share.0);
    let opening = release.open(&wrong, &share_key(500), &mut world.rng).unwrap().err().unwrap();
    let share = held.transcript.piece(Leaf::Share(0, 1)).unwrap();
    let given = release::Given::Share(wrong);
    world.chain.run(|store| release::give(store, signer(1), now, event, &given, None)).unwrap();
    world.chain.run(|store| release::complain(store, ANYONE, now, event, 1, &share, &opening)).unwrap();
    assert_eq!(world.cohort(0).seats[0].bond, 0);

    world.chain.now += config.challenge_time;
    let now = world.chain.now;
    world.chain.run(|store| activate(store, now, 0, run)).unwrap();
    let cohort = world.cohort(0);
    assert_eq!((cohort.busy, cohort.held), (false, world.secret(0).reservation));
    // Another cohort can make it.
    world.chain.run(|store| crate::program::reassign(store, now, &new[0])).unwrap();
    assert!(matches!(world.secret(1).state, State::Pending { .. }));
}

/// Nor do secrets move to an heir with such a seat. They stay where they are covered, and go to another heir.
#[test]
fn an_heir_takes_nothing_once_a_seat_is_excluded() {
    let mut world = World::new(2);
    world.close();
    let first = world.chain.cohort(21..=20 + N);
    assert_eq!(world.heir(0), Some(first));
    let before = world.moved(1, first, 0, &[0], &[1, 2, 3]);
    let run = world.move_to(1, first, 0, &[1], &[1, 2, 3]).unwrap();
    let (transcript, _) = world.dealt(first, run, |_| ());
    world.accepted(first, run, &transcript);
    let share = world.held[&(first, before)].shares[2][0].clone();
    let leaked = Leaked { cohort: first, run: before, item: 0, seat: 3 };
    world.leak(ANYONE, ANYONE.account().unwrap(), leaked, &share).unwrap();

    let (state, held) = (world.secret(1).state, world.cohort(0).held);
    world.chain.now += world.chain.config().challenge_time;
    let now = world.chain.now;
    world.chain.run(|store| activate(store, now, first, run)).unwrap();
    assert_eq!((world.secret(1).state, world.cohort(0).held), (state, held));
    let second = world.chain.cohort(31..=30 + N);
    assert_eq!(world.heir(0), Some(second));
    world.moved(1, second, 0, &[1], &[1, 2, 3]);
}
