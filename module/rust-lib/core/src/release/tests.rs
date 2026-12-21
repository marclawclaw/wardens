use std::prelude::v1::*;
use std::vec;

use rand::SeedableRng;
use rand_chacha::ChaCha20Rng;
use wardens_threshold::derive::Derivation;
use wardens_threshold::release::Release;
use wardens_threshold::{
    dkg, interpolate_public, EncryptionSecret, KeyPackage, Params, PublicKeyPackage, Recipients, Round, WireScalar,
};

use super::*;
use crate::anchor;
use crate::bond::Registration;
use crate::cohort::Batch;
use crate::program::{Capacity, EventType};
use crate::testing::{self, account, share_key, signer, Chain, FINE, HOUR, LEAST, SEAT_BOND};
use crate::transcript::{SignedDeal, Transcript};

const REQUESTER: Caller = Caller::Program([50; 32]);
const OTHER: Caller = Caller::Program([51; 32]);
const ANYONE: Caller = Caller::Account([88; 32]);
const PAYER: [u8; 32] = [77; 32];
const RESERVED: u128 = 150;
/// How long the wardens have for an event when there is no other, and what an event costs.
const TIME: u64 = HOUR + HOUR / 10;
const FEES: u128 = 6 * 3;

// The extension's event types.
const RELEASE: u8 = 0;
const TO_NAMED: u8 = 1;
const DERIVE: u8 = 2;
const RETIRE: u8 = 3;
const NOT_ALLOWED: u8 = 4;
const BY_OTHER: u8 = 5;

/// A cohort of 6 that holds two secrets, any 3 of whose shares open one.
struct World {
    chain: Chain,
    transcript: Transcript,
    secrets: Vec<SecretId>,
    publics: Vec<PublicKeyPackage>,
    /// Every seat's shares.
    shares: Vec<Vec<KeyPackage>>,
    recipient: EncryptionSecret,
    rng: ChaCha20Rng,
}

impl World {
    fn new() -> Self {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let mut chain = Chain::new(testing::config(6, 3));
        // Seat 2 has bond to spare, so it is in the pool.
        chain.register(2, 2 * LEAST).unwrap();
        let cohort = chain.cohort(1..=6);
        let secrets = vec![[1; 32], [2; 32]];
        let params = Params::new(6, 3).unwrap();
        let recipients = Recipients::new(params, (1..=6).map(|i| share_key(i).public()).collect()).unwrap();
        let scope = anchor::scope(&chain.config(), cohort, 0, None);
        let round = Round::new(scope, secrets.clone(), recipients).unwrap();
        let deals: Vec<_> = params.seats().map(|seat| dkg::deal(&round, seat, &mut rng).unwrap()).collect();
        let qualified = dkg::qualify(&round, &deals, &[]).unwrap();
        let publics = dkg::public_packages(&round, &qualified).unwrap();
        let open = |seat: Seat| {
            let rng = &mut ChaCha20Rng::seed_from_u64(seat.into());
            dkg::key_packages(&round, &qualified, &publics, seat, &share_key(seat), rng).unwrap().unwrap()
        };
        let shares = params.seats().map(open).collect();
        let sign = |deal: wardens_threshold::Deal| {
            let key = share_key(deal.dealer);
            SignedDeal::new(&scope, &secrets, deal, &key, &mut ChaCha20Rng::seed_from_u64(9)).unwrap()
        };
        let signed: Vec<_> = deals.into_iter().map(sign).collect();
        let transcript = Transcript::new(params, secrets.len(), &qualified, &signed).unwrap();

        let recipient = EncryptionSecret::random(&mut rng);
        let event = |action, raiser| EventType { action, raiser };
        let events = vec![
            event(Action::Release, REQUESTER),
            event(Action::ReleaseToNamed, REQUESTER),
            event(Action::Derive, REQUESTER),
            event(Action::Retire, REQUESTER),
            event(Action::Release, REQUESTER),
            event(Action::Release, OTHER),
        ];
        chain.write(&[0; 32], &Extension { requesters: vec![REQUESTER], events });
        for (item, id) in secrets.iter().enumerate() {
            let key = transcript.keys[item];
            let secret = Secret {
                requester: REQUESTER,
                extension: [0; 32],
                events: vec![RELEASE, TO_NAMED, DERIVE, RETIRE, BY_OTHER],
                recipient: *recipient.public().as_bytes(),
                value: 100,
                context: [0; 32],
                reservation: RESERVED,
                state: State::Active { cohort, run: 0, item: item as u16, key },
                drawn: None,
                last: None,
            };
            chain.write(id, &secret);
        }
        let stage = Stage::Active { anchor: transcript.anchor() };
        chain.write(&(cohort, 0), &Run { starter: 1, secrets: secrets.clone(), stage, source: None });
        let mut holder: Cohort = chain.read(&cohort);
        holder.held = 2 * RESERVED;
        holder.batches = vec![Batch { run: 0, secrets: secrets.len() as u16, events: 0 }];
        chain.write(&cohort, &holder);
        chain.write(&(), &Capacities(vec![Capacity { cohort, free: SEAT_BOND - 2 * RESERVED }]));
        Self { chain, transcript, secrets, publics, shares, recipient, rng }
    }

    fn raise(&mut self, caller: Caller, item: usize, kind: u8, point: Option<Bytes32>) -> Result<u64, Error> {
        let (now, id) = (self.chain.now, self.secrets[item]);
        self.chain.run(|store| raise(store, caller, now, &id, kind, point, PAYER))
    }

    fn event(&self, number: u64) -> Event {
        self.chain.read(&number)
    }

    fn release(&self, number: u64) -> Release<'_> {
        let event = self.event(number);
        let scope = scope(&self.chain.config(), number, &event);
        let recipient = Point::from_vetted(event.point).unwrap();
        Release::new(scope, event.secret, &self.publics[usize::from(event.item)], recipient).unwrap()
    }

    /// A seat's part in an event, with its `Y_i` if that is needed.
    fn part(&mut self, number: u64, seat: Seat) -> (Given, Option<Piece>) {
        let event = self.event(number);
        let item = usize::from(event.item);
        let mut rng = self.rng.clone();
        let key = &self.shares[usize::from(seat) - 1][item];
        let part = if event.action == Action::Derive {
            let scope = scope(&self.chain.config(), number, &event);
            let base = Point::from_vetted(event.point).unwrap();
            let derivation = Derivation::new(scope, event.secret, &self.publics[item], base).unwrap();
            (Given::Part(derivation.part(key, &mut rng).unwrap()), Some(self.share(event.item, seat)))
        } else {
            (Given::Share(self.release(number).contribute(key, &mut rng).unwrap()), None)
        };
        self.rng = rng;
        part
    }

    fn share(&self, item: u16, seat: Seat) -> Piece {
        self.transcript.piece(Leaf::Share(item, seat)).unwrap()
    }

    fn give(&mut self, by: u16, number: u64, (given, share): &(Given, Option<Piece>)) -> Result<(), Error> {
        let now = self.chain.now;
        self.chain.run(|store| give(store, signer(by), now, number, given, share.as_ref()))
    }

    fn give_all(&mut self, number: u64, seats: &[Seat]) {
        for &seat in seats {
            let part = self.part(number, seat);
            self.give(seat, number, &part).unwrap();
        }
    }

    fn complete(&mut self, number: u64, seats: &[Seat]) -> Result<(), Error> {
        let now = self.chain.now;
        self.chain.run(|store| complete(store, now, number, seats))
    }

    fn miss(&mut self, number: u64, seat: Seat) -> Result<(), Error> {
        let (now, proof) = (self.chain.now, self.chain.proof(seat));
        self.chain.run(|store| miss(store, ANYONE, now, number, seat, &proof))
    }

    /// A seat gives a wrong share. Returns it.
    fn give_wrong(&mut self, number: u64, seat: Seat) -> Contribution {
        let (Given::Share(mut wrong), _) = self.part(number, seat) else { unreachable!() };
        wrong.share = WireScalar(wrong.share.0 + wrong.share.0);
        self.give(seat, number, &(Given::Share(wrong), None)).unwrap();
        wrong
    }

    /// The recipient shows that it is wrong.
    fn complain(&mut self, number: u64, wrong: &Contribution) -> Result<(), Error> {
        let mut rng = self.rng.clone();
        let opening = self.release(number).open(wrong, &self.recipient, &mut rng).unwrap().err().unwrap();
        let (now, share) = (self.chain.now, self.share(self.event(number).item, wrong.seat));
        self.chain.run(|store| complain(store, ANYONE, now, number, wrong.seat, &share, &opening))
    }

    fn secret(&self, item: usize) -> Secret {
        self.chain.read(&self.secrets[item])
    }

    fn cohort(&self) -> Cohort {
        self.chain.read(&0)
    }

    fn room(&self) -> u128 {
        self.chain.read::<Capacities>(&()).0[0].free
    }
}

fn point(i: u64) -> Point {
    EncryptionSecret::random(&mut ChaCha20Rng::seed_from_u64(i)).public()
}

#[test]
fn only_the_program_that_the_policy_names_raises_its_events() {
    let mut world = World::new();
    // Not another program, nor an account, whatever its id.
    for caller in [OTHER, ANYONE, Caller::Account([50; 32]), signer(1)] {
        assert_eq!(world.raise(caller, 0, RELEASE, None), Err(Error::Forbidden));
    }
    assert_eq!(world.raise(REQUESTER, 0, BY_OTHER, None), Err(Error::Forbidden));
    // The extension has this one, and the secret's policy does not. There is no seventh.
    for kind in [NOT_ALLOWED, 6, 255] {
        assert_eq!(world.raise(REQUESTER, 0, kind, None), Err(Error::Forbidden));
    }
    // A secret that is not there yet cannot be released.
    let (id, secret) = (world.secrets[1], world.secret(1));
    for state in
        [State::Pending { since: 0, capacities: [0; 32] }, State::Assigned { cohort: 0, since: 0, run: Some(0) }]
    {
        world.chain.write(&id, &Secret { state, ..secret.clone() });
        assert_eq!(world.raise(REQUESTER, 1, RELEASE, None), Err(Error::WrongState));
    }
    world.chain.write(&id, &secret);
    assert_eq!(world.chain.read::<Head>(&()).events, 0);
    assert_eq!(world.raise(REQUESTER, 0, RELEASE, None), Ok(0));
}

#[test]
fn an_event_fixes_the_recipient() {
    let mut world = World::new();
    // The policy's recipient cannot be changed, and one that the raiser names must be a key.
    let mine = point(5).eighth();
    assert_eq!(world.raise(REQUESTER, 0, RELEASE, Some(mine)), Err(Error::Invalid));
    assert_eq!(world.raise(REQUESTER, 0, TO_NAMED, None), Err(Error::Invalid));
    let identity = {
        let mut bytes = [0; 32];
        bytes[0] = 1;
        bytes
    };
    let no_point = (0..).map(|i| [i; 32]).find(|bytes| Point::from_eighth(*bytes).is_none()).unwrap();
    for bad in [no_point, identity] {
        assert_eq!(world.raise(REQUESTER, 0, TO_NAMED, Some(bad)), Err(Error::Invalid));
        assert_eq!(world.raise(REQUESTER, 0, DERIVE, Some(bad)), Err(Error::Invalid));
    }
    assert_eq!(world.raise(REQUESTER, 0, RETIRE, Some(mine)), Err(Error::Invalid));
    let first = world.raise(REQUESTER, 0, RELEASE, None).unwrap();
    assert_eq!(world.event(first).point, *world.recipient.public().as_bytes());
    let second = world.raise(REQUESTER, 1, TO_NAMED, Some(mine)).unwrap();
    assert_eq!(world.event(second).point, *point(5).as_bytes());

    // A share for one event is no good for another, even of the same seat.
    let (given, _) = world.part(first, 3);
    assert_eq!(world.give(3, second, &(given, None)), Err(Error::Invalid));
    assert_eq!(world.give(3, first, &(given, None)), Ok(()));
}

#[test]
fn a_release_opens_to_the_secret() {
    let mut world = World::new();
    let event = world.raise(REQUESTER, 0, RELEASE, None).unwrap();
    assert_eq!(world.secret(0).last, Some(event));
    let part = world.part(event, 1);
    // Only for oneself, and once.
    assert_eq!(world.give(2, event, &part), Err(Error::Forbidden));
    assert_eq!(world.give(7, event, &part), Err(Error::Forbidden));
    world.give(1, event, &part).unwrap();
    assert_eq!(world.give(1, event, &part), Err(Error::Exists));
    // Nothing else happens to the secret now.
    for (kind, point) in [(RELEASE, None), (DERIVE, Some(point(5).eighth())), (RETIRE, None)] {
        assert_eq!(world.raise(REQUESTER, 0, kind, point), Err(Error::WrongState));
    }
    world.chain.now += HOUR;
    world.give_all(event, &[4, 6]);

    let given = [1, 4, 6].map(|seat| match world.chain.read::<Gift>(&(event, seat)).given {
        Given::Share(share) => share,
        Given::Part(_) => unreachable!(),
    });
    let (release, mut rng) = (world.release(event), world.rng.clone());
    let secret = release.open_bundle(&given, &world.recipient, &mut rng).unwrap().secret.unwrap();
    assert_eq!(*EncryptionSecret::from_bytes(secret.to_bytes()).unwrap().public().as_bytes(), world.transcript.keys[0]);
    assert!(release.open_bundle(&given, &EncryptionSecret::random(&mut rng), &mut rng).is_err());

    // It is closed once the last of them had its time to be contested.
    for wrong in [&[1, 4][..], &[1, 4, 4], &[4, 1, 6], &[1, 4, 6, 6]] {
        assert_eq!(world.complete(event, wrong), Err(Error::Invalid));
    }
    world.chain.now += 24 * HOUR - 1;
    assert_eq!(world.complete(event, &[1, 4, 6]), Err(Error::WrongState));
    world.chain.now += 1;
    assert_eq!(world.complete(event, &[1, 4, 5]), Err(Error::NotFound));
    world.complete(event, &[1, 4, 6]).unwrap();
    assert_eq!(world.event(event).done, Some(vec![1, 4, 6]));
    let key = world.transcript.keys[0];
    assert_eq!(world.secret(0).state, State::Over { cohort: 0, run: 0, item: 0, key });
    // The other secret is still covered.
    assert_eq!((world.cohort().held, world.room()), (RESERVED, SEAT_BOND - RESERVED));
    assert_eq!(world.complete(event, &[1, 4, 6]), Err(Error::WrongState));
    assert_eq!(world.raise(REQUESTER, 0, RELEASE, None), Err(Error::WrongState));
    let late = world.part(event, 5);
    assert_eq!(world.give(5, event, &late), Err(Error::WrongState));
}

#[test]
fn a_wrong_share_costs_its_warden_the_bond() {
    let mut world = World::new();
    let event = world.raise(REQUESTER, 0, RELEASE, None).unwrap();
    let (good, _) = world.part(event, 1);
    world.give(1, event, &(good, None)).unwrap();
    let wrong = world.give_wrong(event, 2);

    let mut rng = world.rng.clone();
    let opening = world.release(event).open(&wrong, &world.recipient, &mut rng).unwrap().err().unwrap();
    let (share, other, now) = (world.share(0, 2), world.share(1, 2), world.chain.now);
    let mut complain = |seat, share: &Piece, opening: &Opening| {
        world.chain.run(|store| complain(store, ANYONE, now, event, seat, share, opening))
    };
    // About another seat, or with another secret's share.
    assert_eq!(complain(1, &share, &opening), Err(Error::Invalid));
    assert_eq!(complain(2, &other, &opening), Err(Error::Invalid));
    assert_eq!(complain(3, &share, &opening), Err(Error::NotFound));
    complain(2, &share, &opening).unwrap();
    assert_eq!(complain(2, &share, &opening), Err(Error::WrongState), "once");
    // All but what covers the other secret. A quarter goes to whoever showed it.
    let taken = SEAT_BOND - RESERVED;
    assert_eq!(world.chain.paid, vec![Payment::Out { to: [88; 32], amount: taken / 4 }]);
    let cohort = world.cohort();
    assert_eq!(cohort.warden(2).unwrap().standing, Standing::Excluded);
    assert_eq!((cohort.warden(2).unwrap().bond, cohort.phase), (RESERVED, Phase::Closed));

    // Its share does not count, and the others still release the secret.
    world.give_all(event, &[5, 6]);
    world.chain.now += 24 * HOUR;
    assert_eq!(world.complete(event, &[1, 2, 5]), Err(Error::WrongState));
    world.complete(event, &[1, 5, 6]).unwrap();
    assert_eq!(world.cohort().held, RESERVED);
    let part = world.part(event, 2);
    assert_eq!(world.give(2, event, &part), Err(Error::WrongState));
}

#[test]
fn a_complaint_about_a_right_share_comes_to_nothing() {
    let mut world = World::new();
    let event = world.raise(REQUESTER, 0, RELEASE, None).unwrap();
    world.give_all(event, &[1]);
    let Given::Share(given) = world.chain.read::<Gift>(&(event, 1)).given else { unreachable!() };
    // An opening of something else, which is a true one of that.
    let mut wrong = given;
    wrong.share = WireScalar(wrong.share.0 + wrong.share.0);
    let mut rng = world.rng.clone();
    let opening = world.release(event).open(&wrong, &world.recipient, &mut rng).unwrap().err().unwrap();
    let share = world.share(0, 1);
    let now = world.chain.now;
    let result = world.chain.run(|store| complain(store, ANYONE, now, event, 1, &share, &opening));
    assert_eq!(result, Err(Error::Unfounded));
    assert_eq!(world.cohort().warden(1).unwrap().standing, Standing::Seated);
}

#[test]
fn a_derived_value_leaves_the_secret_where_it_is() {
    let mut world = World::new();
    let h = point(5);
    let events = [0, 1].map(|_| world.raise(REQUESTER, 0, DERIVE, Some(h.eighth())).unwrap());
    assert_eq!(world.event(events[1]).previous, Some(events[0]));
    assert_eq!(world.secret(0).last, Some(events[1]));

    // A part is checked against the share behind it.
    let (given, share) = world.part(events[0], 2);
    let other = world.share(0, 3);
    assert_eq!(world.give(2, events[0], &(given, None)), Err(Error::Invalid));
    assert_eq!(world.give(2, events[0], &(given, Some(other))), Err(Error::Invalid));
    assert_eq!(world.give(2, events[1], &(given, share.clone())), Err(Error::Invalid), "another event's");
    let Given::Part(mut wrong) = given else { unreachable!() };
    wrong.value = point(6);
    assert_eq!(world.give(2, events[0], &(Given::Part(wrong), share.clone())), Err(Error::Invalid));
    world.give(2, events[0], &(given, share)).unwrap();
    world.give_all(events[0], &[3, 5]);
    // There is nothing to wait for.
    world.complete(events[0], &[2, 3, 5]).unwrap();
    assert!(matches!(world.secret(0).state, State::Active { .. }));
    assert_eq!(world.cohort().held, 2 * RESERVED);

    let parts = [2, 3, 5].map(|seat| match world.chain.read::<Gift>(&(events[0], seat)).given {
        Given::Part(part) => part,
        Given::Share(_) => unreachable!(),
    });
    let scope = scope(&world.chain.config(), events[0], &world.event(events[0]));
    let derivation = Derivation::new(scope, world.secrets[0], &world.publics[0], h).unwrap();
    let (value, faults) = derivation.combine(&parts).unwrap();
    assert!(faults.is_empty());
    assert_eq!(*interpolate_public(&world.publics[0], &[2, 3, 5]).unwrap().as_bytes(), world.transcript.keys[0]);

    // It is `s·H`: a release gives the same `s`.
    let event = world.raise(REQUESTER, 0, RELEASE, None).unwrap();
    world.give_all(event, &[1, 2, 3]);
    let given = [1, 2, 3].map(|seat| match world.chain.read::<Gift>(&(event, seat)).given {
        Given::Share(share) => share,
        Given::Part(_) => unreachable!(),
    });
    let mut rng = world.rng.clone();
    let opened = world.release(event).open_bundle(&given, &world.recipient, &mut rng).unwrap();
    assert_eq!((h.element() * *opened.secret.unwrap()).compress().as_bytes(), value.as_bytes());
}

#[test]
fn a_retired_secret_is_given_up() {
    let mut world = World::new();
    let event = world.raise(REQUESTER, 1, RETIRE, None).unwrap();
    assert!(matches!(world.secret(1).state, State::Over { item: 1, .. }));
    assert_eq!((world.cohort().held, world.room()), (RESERVED, SEAT_BOND - RESERVED));
    assert_eq!(world.event(event).done, Some(vec![]));
    // It does not release anything.
    let recipient = world.recipient.public();
    let scope = scope(&world.chain.config(), event, &world.event(event));
    let release = Release::new(scope, world.secrets[1], &world.publics[1], recipient).unwrap();
    let given = release.contribute(&world.shares[0][1], &mut world.rng.clone()).unwrap();
    assert_eq!(world.give(1, event, &(Given::Share(given), None)), Err(Error::WrongState));
    assert_eq!(world.raise(REQUESTER, 1, RELEASE, None), Err(Error::WrongState));
}

#[test]
fn wardens_that_miss_a_release_pay() {
    let mut world = World::new();
    let event = world.raise(REQUESTER, 0, RELEASE, None).unwrap();
    world.give_all(event, &[1, 3]);
    world.chain.now += TIME - 1;
    assert_eq!(world.miss(event, 2), Err(Error::WrongState), "it has its time");
    world.chain.now += 1;
    assert_eq!(world.miss(event, 1), Err(Error::WrongState), "it gave its share");
    let before = world.chain.read::<Registration>(&account(2)).bond;
    world.miss(event, 2).unwrap();
    assert_eq!(world.cohort().warden(2).unwrap().standing, Standing::Lost);
    assert!(world.chain.read::<Registration>(&account(2)).away);
    assert_eq!(before - world.chain.read::<Registration>(&account(2)).bond, FINE);
    assert_eq!(world.chain.paid, vec![Payment::Out { to: [88; 32], amount: FINE / 4 }]);
    assert_eq!(world.miss(event, 2), Err(Error::WrongState), "once");

    // The secret may depend on it, so its share still counts. Then there are enough, and nobody else pays.
    world.give_all(event, &[2]);
    assert_eq!(world.miss(event, 4), Err(Error::WrongState));
    world.chain.now += 24 * HOUR;
    world.complete(event, &[1, 2, 3]).unwrap();
}

#[test]
fn an_event_pays_the_wardens_that_serve_it() {
    let mut world = World::new();
    let event = world.raise(REQUESTER, 0, DERIVE, Some(point(5).eighth())).unwrap();
    assert_eq!(world.chain.paid, vec![Payment::In { from: PAYER, amount: FEES }]);
    for seat in [2, 3, 5, 6] {
        world.give_all(event, &[seat]);
        assert_eq!(world.chain.paid, vec![Payment::Out { to: account(seat), amount: 3 }]);
    }
    world.complete(event, &[2, 3, 5]).unwrap();
    assert_eq!(world.chain.paid, vec![Payment::Out { to: PAYER, amount: 6 }], "two seats gave nothing");
    world.raise(REQUESTER, 0, RETIRE, None).unwrap();
    assert!(world.chain.paid.is_empty(), "nobody has to do anything");
}

#[test]
fn many_events_do_not_make_wardens_late() {
    let mut world = World::new();
    let start = world.chain.now;
    for _ in 0..100 {
        world.raise(REQUESTER, 0, DERIVE, Some(point(5).eighth())).unwrap();
    }
    assert_eq!(world.event(0).due, start + TIME);
    let last = start + HOUR + 100 * HOUR / 10;
    assert_eq!(world.event(99).due, last);
    // They can serve any of them in any order.
    world.give_all(99, &[1, 3]);
    world.chain.now = last - 1;
    assert_eq!(world.miss(99, 2), Err(Error::WrongState));
    world.chain.now += 1;
    world.miss(99, 2).unwrap();
    // A cohort that has been through with everything has the time of one event again.
    world.chain.now += HOUR;
    let event = world.raise(REQUESTER, 1, DERIVE, Some(point(5).eighth())).unwrap();
    assert_eq!(world.event(event).due, world.chain.now + TIME);
}

#[test]
fn a_complaint_gives_the_others_their_time_again() {
    let mut world = World::new();
    let event = world.raise(REQUESTER, 0, RELEASE, None).unwrap();
    world.give_all(event, &[1, 3]);
    let wrong = world.give_wrong(event, 2);
    world.chain.now += 2 * TIME;
    assert_eq!(world.miss(event, 4), Err(Error::WrongState), "there are enough parts");
    world.complain(event, &wrong).unwrap();
    // Until now, nobody told them that theirs are needed.
    world.chain.now += HOUR - 1;
    for seat in [4, 5, 6] {
        assert_eq!(world.miss(event, seat), Err(Error::WrongState));
    }
    world.chain.now += 1;
    world.miss(event, 4).unwrap();
}

#[test]
fn a_wrong_share_costs_the_whole_bond_in_the_end() {
    let mut world = World::new();
    // Each secret reserves half of what a seat has.
    let half = SEAT_BOND / 2;
    for (item, id) in world.secrets.clone().iter().enumerate() {
        world.chain.write(id, &Secret { reservation: half, ..world.secret(item) });
    }
    world.chain.write(&0, &Cohort { held: SEAT_BOND, ..world.cohort() });
    world.chain.write(&(), &Capacities(vec![Capacity { cohort: 0, free: 0 }]));
    let event = world.raise(REQUESTER, 0, RELEASE, None).unwrap();
    let wrong = world.give_wrong(event, 2);
    world.complain(event, &wrong).unwrap();
    assert_eq!(world.chain.paid, vec![Payment::Out { to: [88; 32], amount: half / 4 }]);
    assert_eq!(world.cohort().warden(2).unwrap().bond, half, "it covers the other secret");
    world.give_all(event, &[1, 3, 4]);
    world.chain.now += 24 * HOUR;
    world.complete(event, &[1, 3, 4]).unwrap();
    assert_eq!(world.cohort().warden(2).unwrap().bond, half);
    let kept = world.chain.read::<Head>(&()).kept;
    world.raise(REQUESTER, 1, RETIRE, None).unwrap();
    let cohort = world.cohort();
    assert_eq!((cohort.warden(2).unwrap().bond, cohort.warden(1).unwrap().bond), (0, SEAT_BOND));
    assert_eq!(world.chain.read::<Head>(&()).kept - kept, half);
}

#[test]
fn nobody_owes_a_part_of_a_retired_secret() {
    let mut world = World::new();
    let event = world.raise(REQUESTER, 0, DERIVE, Some(point(5).eighth())).unwrap();
    world.give_all(event, &[1]);
    let late = world.part(event, 2);
    assert_eq!(world.complete(event, &[]), Err(Error::Invalid), "it has its time");
    world.raise(REQUESTER, 0, RETIRE, None).unwrap();
    world.chain.now += 2 * TIME;
    assert_eq!(world.miss(event, 2), Err(Error::WrongState));
    assert_eq!(world.give(2, event, &late), Err(Error::WrongState));
    assert_eq!(world.complete(event, &[1]), Err(Error::Invalid));
    world.complete(event, &[]).unwrap();
    assert_eq!(world.chain.paid, vec![Payment::Out { to: PAYER, amount: FEES - 3 }]);
    assert_eq!(world.complete(event, &[]), Err(Error::WrongState), "once");
}
