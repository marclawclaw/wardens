//! What cohorts do about events.
use wardens_core::release::{scope, Event, Gift, Given};
use wardens_threshold::derive::Derivation;
use wardens_threshold::release::Release;

use super::*;

pub(super) const RELEASE: u8 = 0;
pub(super) const DERIVE: u8 = 1;
pub(super) const RETIRE: u8 = 2;

impl World {
    /// A cohort of 6 that holds two secrets, any 3 of whose shares open one.
    pub(super) fn holding() -> (Self, Vec<SecretId>) {
        let mut world = World::new(config(6, 3), 6);
        world.formed(1);
        let secrets = world.request(2);
        world.until("the secrets are active", 120, |world| world.active(&secrets));
        (world, secrets)
    }

    pub(super) fn raise(&self, secret: SecretId, kind: u8, point: Option<[u8; 32]>) -> u64 {
        let Outcome::Number(number) = self.user(Instruction::RaiseEvent { secret, kind, point }) else {
            unreachable!()
        };
        number
    }

    /// What LEZ shows now becomes final.
    pub(super) fn settle(&mut self) {
        let end = self.now + timing().settle + MINUTE;
        while self.now < end {
            self.step();
        }
    }

    fn gifts(&self, event: u64) -> Vec<Given> {
        let gifts = (1..=6).filter_map(|seat| Reader(&self.lez).find::<Gift>(&(event, seat)).unwrap());
        gifts.map(|gift| gift.given).collect()
    }

    pub(super) fn done(&self, event: u64) -> bool {
        self.get::<Event>(&event).done.is_some()
    }

    /// What is public about the shares of an event's secret, as any warden has it.
    fn public(&mut self, event: &Event) -> PublicKeyPackage {
        let head: Head = self.get(&());
        for warden in &mut self.wardens {
            let Some(node) = &mut warden.node else { continue };
            let mut member = node.cohorts.remove(&event.cohort).unwrap();
            let loaded = node.load_batch(&Reader(&self.lez), &head, event.cohort, &mut member, event.run);
            let public = loaded.map(|()| member.batches[&event.run].publics[usize::from(event.item)].clone());
            node.cohorts.insert(event.cohort, member);
            if let Ok(public) = public {
                return public;
            }
        }
        panic!("nobody has the transcript");
    }

    /// The recipient opens what a release gave it.
    fn open(&mut self, number: u64) -> Scalar {
        let event: Event = self.get(&number);
        let public = self.public(&event);
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let recipient = EncryptionSecret::random(&mut rng);
        let scope = scope(&self.get::<Head>(&()).config, number, &event);
        let release = Release::new(scope, event.secret, &public, recipient.public()).unwrap();
        let share = |given| match given {
            Given::Share(share) => share,
            Given::Part(_) => panic!("a part of a derived value"),
        };
        let shares: Vec<_> = self.gifts(number).into_iter().map(share).collect();
        let secret = release.open_bundle(&shares, &recipient, &mut rng).unwrap().secret.unwrap();
        *secret
    }

    fn key(&self, id: &SecretId) -> [u8; 32] {
        match self.get::<Secret>(id).state {
            State::Active { key, .. } | State::Over { key, .. } => key,
            _ => panic!("it has no key yet"),
        }
    }
}

fn times_base(scalar: &Scalar) -> [u8; 32] {
    (curve25519_dalek::constants::ED25519_BASEPOINT_POINT * scalar).compress().to_bytes()
}

#[test]
fn a_cohort_releases_a_secret_on_its_event_and_no_other() {
    let (mut world, secrets) = World::holding();
    // It gives nothing unasked.
    let start = world.now;
    world.until("time passes", 100, |world| world.now > start + 90 * MINUTE);
    let gift = wardens_core::store::key::<Gift>(&(0, 1))[0];
    let none = |world: &World| world.lez.0.borrow().keys().all(|key| key[0] != gift);
    assert!(none(&world));

    let event = world.raise(secrets[0], RELEASE, None);
    let raised = world.now;
    while world.now < raised + timing().settle {
        world.step();
        assert!(none(&world), "the event may not be final yet");
    }
    world.until("three wardens give their shares", 5, |world| world.gifts(event).len() >= 3);
    assert_eq!(times_base(&world.open(event)), world.key(&secrets[0]));
    world.until("the release is over", 60, |world| world.done(event));
    assert!(matches!(world.get::<Secret>(&secrets[0]).state, State::Over { .. }));
    assert_eq!(world.gifts(event).len(), 3, "the others need not pay for theirs");

    // Every node knows once that is final, and the other secret is where it was.
    world.settle();
    for warden in &world.wardens {
        let status = warden.node.as_ref().unwrap().status();
        assert_eq!(status.cohorts[0].active, 1);
        assert!(warden.node.as_ref().unwrap().cohorts[&0].duties.is_empty());
    }
    assert!(world.active(&secrets[1..]));
    assert!((1..=6).all(|seat| world.cohort(0).warden(seat).unwrap().standing == Standing::Seated));
}

#[test]
fn others_step_in_for_wardens_that_are_off() {
    let (mut world, secrets) = World::holding();
    let event = world.raise(secrets[1], RELEASE, None);
    // Whoever they are, three of the six are enough. One of them restarts, and finds the event again.
    for index in [0, 2, 4] {
        world.wardens[index].node = None;
    }
    world.start(1);
    world.until("the release is over", 60, |world| world.done(event));
    assert_eq!(times_base(&world.open(event)), world.key(&secrets[1]));
}

#[test]
fn an_event_that_was_replaced_is_not_served() {
    let (mut world, secrets) = World::holding();
    let records = world.lez.0.borrow().clone();
    let event = world.raise(secrets[0], RELEASE, None);
    for _ in 0..6 {
        world.step();
    }
    // The blocks since are replaced, and the same number is another event now.
    *world.lez.0.borrow_mut() = records;
    let point = EncryptionSecret::random(&mut ChaCha20Rng::seed_from_u64(8)).public();
    assert_eq!(world.raise(secrets[1], DERIVE, Some(point.eighth())), event);
    let replaced = world.now;
    while world.now < replaced + timing().settle {
        world.step();
        assert!(world.gifts(event).is_empty(), "the wait starts anew");
    }
    world.until("the value is there", 10, |world| world.done(event));
    assert!(world.gifts(event).iter().all(|given| matches!(given, Given::Part(_))));
    assert!(world.active(&secrets));
}

#[test]
fn what_vanishes_from_lez_is_forgotten() {
    let (mut world, secrets) = World::holding();
    let records = world.lez.0.borrow().clone();
    world.raise(secrets[0], RELEASE, None);
    let gone = world.request_more(1);
    for _ in 0..6 {
        world.step();
    }
    *world.lez.0.borrow_mut() = records;
    for _ in 0..30 {
        world.step();
    }
    // Another request has the number of the one that is gone.
    let other = world.request_from(9, 1);
    assert_ne!(other, gone);
    world.until("the new secret is active", 120, |world| world.active(&other));
    let event = world.raise(secrets[0], RELEASE, None);
    let raised = world.now;
    while world.now < raised + timing().settle {
        world.step();
        assert!(world.gifts(event).is_empty(), "it is a new one");
    }
    world.until("the release is over", 60, |world| world.done(event));
}

#[test]
fn a_derived_value_comes_out_without_the_secret() {
    let (mut world, secrets) = World::holding();
    let point = EncryptionSecret::random(&mut ChaCha20Rng::seed_from_u64(8)).public();
    let number = world.raise(secrets[0], DERIVE, Some(point.eighth()));
    world.until("the value is there", 10, |world| world.done(number));
    let event: Event = world.get(&number);
    let public = world.public(&event);
    let scope = scope(&world.get::<Head>(&()).config, number, &event);
    let derivation = Derivation::new(scope, event.secret, &public, point).unwrap();
    let part = |given| match given {
        Given::Part(part) => part,
        Given::Share(_) => panic!("a share"),
    };
    let parts: Vec<_> = world.gifts(number).into_iter().map(part).collect();
    let (value, faults) = derivation.combine(&parts).unwrap();
    assert!(faults.is_empty());

    // The secret is still there to be released, and gives the same value.
    let number = world.raise(secrets[0], RELEASE, None);
    world.until("the release is over", 60, |world| world.done(number));
    let secret = world.open(number);
    assert_eq!((point.element() * secret).compress().as_bytes(), value.as_bytes());
}

#[test]
fn a_retired_secret_is_let_go() {
    let (mut world, secrets) = World::holding();
    let event = world.raise(secrets[0], RETIRE, None);
    world.settle();
    for warden in &world.wardens {
        let node = warden.node.as_ref().unwrap();
        assert_eq!(node.status().cohorts[0].active, 1);
        assert!(node.cohorts[&0].batches.is_empty());
    }
    assert!(world.gifts(event).is_empty());
}

#[test]
fn wardens_that_give_nothing_lose_their_seats() {
    let (mut world, secrets) = World::holding();
    let event = world.raise(secrets[0], RELEASE, None);
    for warden in &mut world.wardens[2..6] {
        warden.node = None;
    }
    let lost = |world: &World| {
        let cohort = world.cohort(0);
        cohort.seats.iter().filter(|warden| warden.standing == Standing::Lost).count()
    };
    world.until("the two that are on give theirs", 10, |world| world.gifts(event).len() == 2);
    assert_eq!(lost(&world), 0);
    world.until("the others lose their seats", 120, |world| lost(world) == 4);
    assert!(world.get::<Event>(&event).since + world.get::<Head>(&()).config.release_time <= world.now);

    // One of them comes back. The secret still depends on it, and it helps.
    world.start(3);
    world.until("the release is over", 60, |world| world.done(event));
    assert_eq!(times_base(&world.open(event)), world.key(&secrets[0]));
}
