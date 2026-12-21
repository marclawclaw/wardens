//! Audits by someone who has LEZ's records and a warden's dossier, and trusts neither the wardens nor the dossier.
use wardens_core::release::{Event, Gift, Given};
use wardens_core::store::{key, Record};
use wardens_threshold::WireScalar;

use super::releases::{DERIVE, RELEASE, RETIRE};
use super::*;
use crate::audit::{audit, open_release, Audit, Dossier, Finding};

pub(super) fn recipient() -> EncryptionSecret {
    EncryptionSecret::random(&mut ChaCha20Rng::seed_from_u64(7))
}

impl World {
    fn dossier(&self, id: &SecretId) -> Dossier {
        self.wardens[0].node.as_ref().unwrap().dossier(&self.lez, id).unwrap()
    }

    fn audit(&self, id: &SecretId, dossier: &Dossier) -> Audit {
        audit(&self.lez, id, Some(dossier), Some(&recipient())).unwrap()
    }

    /// Changes a record as no instruction would.
    pub(super) fn tamper<R: Record + borsh::BorshDeserialize>(&self, id: &R::Id, change: impl FnOnce(&mut R)) {
        let mut record: R = self.get(id);
        change(&mut record);
        self.lez.0.borrow_mut().insert(key::<R>(id), borsh::to_vec(&record).unwrap());
    }

    /// Audits after a change that is undone again. Returns the checks that failed.
    fn failures(&self, id: &SecretId, dossier: &Dossier, change: impl FnOnce(&Self)) -> Vec<&'static str> {
        let records = self.lez.0.borrow().clone();
        change(self);
        assert!(*self.lez.0.borrow() != records, "it changes something");
        let audit = self.audit(id, dossier);
        *self.lez.0.borrow_mut() = records;
        let failed = names(&audit, Finding::Failed);
        assert_eq!(audit.finding == Finding::Failed, !failed.is_empty());
        failed
    }
}

fn names(audit: &Audit, finding: Finding) -> Vec<&'static str> {
    audit.checks.iter().filter(|check| check.finding == finding).map(|check| check.name).collect()
}

#[test]
fn an_honest_secret_passes_from_request_to_release() {
    let mut world = World::new(config(6, 3), 6);
    world.formed(1);
    let id = world.request(1)[0];
    // Before it is made there is little to say, and nothing is wrong.
    let before = audit(&world.lez, &id, None, None).unwrap();
    assert_eq!((before.finding, &before.key), (Finding::Unknown, &None));
    assert_eq!(names(&before, Finding::Failed), Vec::<&str>::new());
    world.until("the secret is active", 120, |world| world.active(&[id]));

    let dossier = world.dossier(&id);
    let held = world.audit(&id, &dossier);
    assert_eq!(held.finding, Finding::Passed, "{held:#?}");
    assert_eq!(names(&held, Finding::Unknown), ["opened"]);

    let point = EncryptionSecret::random(&mut ChaCha20Rng::seed_from_u64(8)).public();
    for (action, point) in [(DERIVE, Some(point.eighth())), (RELEASE, None)] {
        let event = world.raise(id, action, point);
        assert_eq!(world.audit(&id, &dossier).finding, Finding::Passed, "while the parts come in");
        world.until("the event is over", 60, |world| world.done(event));
    }
    let released = world.audit(&id, &dossier);
    assert_eq!(names(&released, Finding::Passed).len(), released.checks.len(), "{released:#?}");
    // For everyone else too, but for what only the recipient can tell.
    let public = audit(&world.lez, &id, Some(&dossier), None).unwrap();
    assert_eq!((public.finding, names(&public, Finding::Unknown)), (Finding::Passed, vec!["opened"]));
    // Without a dossier, what LEZ does not hold stays open.
    let alone = audit(&world.lez, &id, None, None).unwrap();
    assert_eq!(names(&alone, Finding::Unknown), ["cohort", "key", "shares", "opened"]);
    assert_eq!(names(&alone, Finding::Failed), Vec::<&str>::new());
}

#[test]
fn a_retired_secret_passes() {
    let (world, secrets) = World::holding();
    world.raise(secrets[1], RETIRE, None);
    let audit = world.audit(&secrets[1], &world.dossier(&secrets[1]));
    assert_eq!(audit.finding, Finding::Passed, "{audit:#?}");
}

#[test]
fn an_audit_finds_what_is_wrong() {
    let (mut world, secrets) = World::holding();
    let (id, other) = (secrets[0], secrets[1]);
    let point = EncryptionSecret::random(&mut ChaCha20Rng::seed_from_u64(8)).public();
    let derived = world.raise(id, DERIVE, Some(point.eighth()));
    world.until("the value is there", 10, |world| world.done(derived));
    let event = world.raise(id, RELEASE, None);
    world.until("the release is over", 60, |world| world.done(event));
    let elsewhere = world.raise(other, DERIVE, Some(point.eighth()));
    let dossier = world.dossier(&id);
    assert_eq!(world.audit(&id, &dossier).finding, Finding::Passed);

    let secret = |change: fn(&mut Secret)| world.failures(&id, &dossier, |world| world.tamper(&id, change));
    let cohort = |change: fn(&mut Cohort)| world.failures(&id, &dossier, |world| world.tamper(&0, change));
    let raised = |change: &dyn Fn(&mut Event)| world.failures(&id, &dossier, |world| world.tamper(&event, change));

    // The draws.
    assert_eq!(cohort(|cohort| cohort.seats[2].account = [77; 32]), ["cohort"]);
    assert_eq!(cohort(|cohort| cohort.beacon += 1), ["cohort"]);
    assert_eq!(secret(|secret| secret.drawn.as_mut().unwrap().beacon += 1), ["assignment"]);
    assert_eq!(secret(|secret| secret.drawn = None), ["assignment"]);
    let capacities = world.get::<Secret>(&id).drawn.unwrap().capacities;
    let failed = world.failures(&id, &dossier, |world| {
        world.tamper::<wardens_core::program::Snapshot>(&capacities, |snapshot| snapshot.capacities.0[0].cohort = 5)
    });
    assert_eq!(failed, ["assignment"]);

    // The key, and the cohort's word for it.
    let failed = secret(|secret| {
        let State::Over { key, .. } = &mut secret.state else { unreachable!() };
        *key = [5; 32];
    });
    assert!(failed.contains(&"key") && failed.contains(&"shares"), "{failed:?}");
    let Stage::Active { anchor } = world.get::<Run>(&(0, 0)).stage else { panic!() };
    let proposal = (0, 0, wardens_core::anchor::digest(&anchor));
    let failed = world.failures(&id, &dossier, |world| {
        world.tamper::<wardens_core::anchor::Proposal>(&proposal, |proposal| proposal.accepted.truncate(1))
    });
    assert_eq!(failed, ["shares"]);

    // Events that the policy does not allow, or that someone else's key was slipped into.
    assert_eq!(raised(&|event| event.action = Action::ReleaseToNamed), ["events"]);
    assert_eq!(raised(&|event| event.action = Action::Derive), ["events"]);
    let mine = *point.as_bytes();
    assert!(raised(&|event| event.point = mine).contains(&"events"));
    assert!(raised(&|event| event.item = 1).contains(&"events"));
    assert!(raised(&|event| event.done = Some(vec![1])).contains(&"events"));
    assert!(raised(&|event| event.done = None).contains(&"events"));
    // One that is left out: the derived value, and the release.
    let forgotten = secret(|secret| secret.last = Some(0));
    assert_eq!(forgotten, ["events"], "it is over, and nothing ended it");
    let failed = world.failures(&id, &dossier, |world| {
        world.tamper(&id, |secret: &mut Secret| secret.last = Some(elsewhere));
    });
    assert!(failed.contains(&"events"));

    // A part that its warden did not make for this event.
    let seat = world.get::<Event>(&event).done.unwrap()[0];
    let failed = world.failures(&id, &dossier, |world| {
        world.tamper(&(event, seat), |gift: &mut Gift| {
            let Given::Share(share) = &mut gift.given else { unreachable!() };
            share.seat = share.seat % 6 + 1;
        })
    });
    assert!(failed.contains(&"events"), "{failed:?}");
    let seat = world.get::<Event>(&derived).done.unwrap()[0];
    let failed = world.failures(&id, &dossier, |world| {
        world.tamper(&(derived, seat), |gift: &mut Gift| {
            let Given::Part(part) = &mut gift.given else { unreachable!() };
            part.value = point;
        })
    });
    assert_eq!(failed, ["events"]);
    // A wrong share, which only the recipient sees.
    let seat = world.get::<Event>(&event).done.unwrap()[0];
    let failed = world.failures(&id, &dossier, |world| {
        world.tamper(&(event, seat), |gift: &mut Gift| {
            let Given::Share(share) = &mut gift.given else { unreachable!() };
            share.share = WireScalar(share.share.0 + share.share.0);
        })
    });
    assert_eq!(failed, ["opened"]);
}

#[test]
fn a_dossier_proves_nothing_unless_lez_has_its_digest() {
    let (world, secrets) = World::holding();
    let id = secrets[0];
    let good = world.dossier(&id);
    let found = |dossier: &Dossier| {
        let audit = world.audit(&id, dossier);
        // Whoever sent it may lie, and the secret is as it was.
        assert_eq!(names(&audit, Finding::Failed), Vec::<&str>::new());
        names(&audit, Finding::Unknown)
    };
    let mut dossier = good.clone();
    dossier.runs[0].pop();
    assert_eq!(found(&dossier), ["key", "shares", "opened"]);
    let mut dossier = good.clone();
    dossier.runs[0][1].dealt[0].sealed[0] ^= 1;
    assert_eq!(found(&dossier), ["key", "shares", "opened"]);
    let mut dossier = good.clone();
    dossier.runs.clear();
    assert_eq!(found(&dossier), ["key", "shares", "opened"]);
    let mut dossier = good.clone();
    dossier.draw.as_mut().unwrap().swap(0, 1);
    assert_eq!(found(&dossier), ["cohort", "opened"]);
    let mut dossier = good;
    dossier.draw = None;
    assert_eq!(found(&dossier), ["cohort", "opened"]);
}

#[test]
fn a_recipient_opens_a_release_and_shows_a_wrong_share() {
    let (mut world, secrets) = World::holding();
    let id = secrets[0];
    let dossier = world.dossier(&id);
    assert!(open_release(&world.lez, &id, None, &recipient()).is_err(), "it was not released");
    let event = world.raise(id, RELEASE, None);
    assert!(open_release(&world.lez, &id, None, &recipient()).unwrap().secret.is_none(), "no shares yet");
    world.until("three wardens give their shares", 5, |world| {
        (1..=6).filter(|seat| Reader(&world.lez).find::<Gift>(&(event, *seat)).unwrap().is_some()).count() >= 3
    });

    // From LEZ alone, and only with the right key.
    let State::Active { key, .. } = world.get::<Secret>(&id).state else { panic!() };
    for dossier in [None, Some(&dossier)] {
        let found = open_release(&world.lez, &id, dossier, &recipient()).unwrap();
        let secret = Scalar::from_canonical_bytes(*found.secret.unwrap()).unwrap();
        assert_eq!((curve25519_dalek::constants::ED25519_BASEPOINT_POINT * secret).compress().to_bytes(), key);
        assert!(found.wrong.is_empty());
        let other = EncryptionSecret::random(&mut ChaCha20Rng::seed_from_u64(8));
        assert!(open_release(&world.lez, &id, dossier, &other).is_err());
    }

    // One of them is wrong. Its warden is out, and another gives its share.
    let seat = (1..=6).find(|seat| Reader(&world.lez).find::<Gift>(&(event, *seat)).unwrap().is_some()).unwrap();
    world.tamper(&(event, seat), |gift: &mut Gift| {
        let Given::Share(share) = &mut gift.given else { unreachable!() };
        share.share = WireScalar(share.share.0 + share.share.0);
    });
    assert!(open_release(&world.lez, &id, None, &recipient()).is_err());
    let mut found = open_release(&world.lez, &id, Some(&dossier), &recipient()).unwrap();
    assert!(found.secret.is_none());
    let (wrong, complaint) = found.wrong.pop().unwrap();
    assert_eq!((wrong, found.wrong.len()), (seat, 0));
    world.user(complaint);
    assert_eq!(world.cohort(0).warden(seat).unwrap().standing, Standing::Excluded);
    world.until("the release is over", 90, |world| world.done(event));
    assert!(open_release(&world.lez, &id, None, &recipient()).unwrap().secret.is_some());
    let audit = world.audit(&id, &dossier);
    assert_eq!(audit.finding, Finding::Passed, "{audit:#?}");
}
