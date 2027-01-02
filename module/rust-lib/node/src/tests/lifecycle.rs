//! Seats filled again, secrets dealt anew to whoever has the seats now, and handed over when a cohort closes.
use wardens_core::cohort::Phase;

use super::*;
use crate::audit::{audit, Finding};

impl World {
    /// Whether a warden that is running still has a file of a batch's deals.
    fn has_batch(&self, cohort: u64, run: u64) -> bool {
        let prefix = format!("batch-{cohort}-{run}-");
        let running = self.wardens.iter().filter(|warden| warden.node.is_some());
        running.into_iter().any(|warden| warden.drawer.0.lock().unwrap().keys().any(|name| name.starts_with(&prefix)))
    }

    /// An audit of a moved secret by someone who trusts no warden, with what the warden `index` keeps of it.
    /// Returns the heirs that it went to, by the draws that the audit checked.
    fn audited(&self, index: usize, id: &SecretId) -> Vec<u64> {
        let dossier = self.wardens[index].node.as_ref().unwrap().dossier(&self.lez, id).unwrap();
        assert_eq!(dossier.runs.len(), 2, "where it is, and where it was");
        let found = audit(&self.lez, id, Some(&dossier), None).unwrap();
        let open: Vec<_> =
            found.checks.iter().filter(|check| check.finding != Finding::Passed).map(|c| c.name).collect();
        assert_eq!(open, ["opened"], "{found:#?}");
        let unchanged = found.checks.iter().find(|check| check.name == "unchanged").unwrap();
        assert_eq!(unchanged.evidence["changes"], 1);
        let assignment = found.checks.iter().find(|check| check.name == "assignment").unwrap();
        let heirs = assignment.evidence["heirs"].as_array().unwrap();
        heirs.iter().map(|heir| heir["cohort"].as_u64().unwrap()).collect()
    }
}

/// The cohort that holds a secret, and the batch that it is in.
fn place(world: &World, id: &SecretId) -> (u64, u64) {
    let State::Active { cohort, run, .. } = world.get::<Secret>(id).state else { panic!("not active") };
    (cohort, run)
}

#[test]
fn a_lost_seat_is_filled_and_dealt_its_shares() {
    let mut world = World::new(config(6, 3), 8);
    world.formed(1);
    let secrets = world.request(2);
    world.until("the secrets are active", 120, |world| world.active(&secrets));
    let (_, before) = place(&world, &secrets[0]);
    let gone = world.warden(0, 2);
    world.wardens[gone].node = None;
    world.until("the seat has another warden", 240, |world| world.warden(0, 2) != gone);
    let newcomer = world.warden(0, 2);
    assert_eq!(world.cohort(0).warden(2).unwrap().from, before + 1);
    world.until("the cohort has dealt the secrets anew", 240, |world| {
        let cohort = world.cohort(0);
        cohort.settled() && !cohort.busy && world.active(&secrets)
    });
    for id in &secrets {
        let (cohort, run) = place(&world, id);
        assert_eq!(cohort, 0);
        assert!(run > before);
        // Whoever has the seat now holds a share, which is worth nothing with the old ones.
        assert!(world.check(id).contains(&2));
    }
    assert!(world.cohort(0).batches.iter().all(|batch| batch.run > before));
    assert!(world.wardens[newcomer]
        .node
        .as_ref()
        .unwrap()
        .events()
        .any(|event| event.what.starts_with("got the rows")));
    // The newcomer did not see the cohort drawn. Another warden did.
    let first = world.warden(0, 1);
    assert_eq!(world.audited(first, &secrets[0]), Vec::<u64>::new());
    // The old shares are of no use with the new ones, and their wardens delete them.
    world.until("the old shares are deleted", 13 * 60, |world| !world.has_batch(0, before));
    assert_eq!(world.audited(first, &secrets[0]), Vec::<u64>::new());
    let dossier = world.wardens[newcomer].node.as_ref().unwrap().dossier(&world.lez, &secrets[0]).unwrap();
    assert_eq!(dossier.runs.len(), 2);
}

#[test]
fn a_warden_can_leave_when_the_others_seated_have_no_bond_to_spare() {
    let mut world = World::new(config(4, 2), 5);
    world.formed(1);
    let leaver = world.warden(0, 1);
    for seat in 2..=4 {
        let index = world.warden(0, seat);
        let spare = world.get::<Registration>(&account(index)).bond;
        let node = world.wardens[index].node.as_mut().unwrap();
        node.change_bond(&world.lez, world.now, Change::TakeBack(spare)).unwrap();
    }
    world.wardens[leaver].node.as_mut().unwrap().leave(&world.lez, world.now, 0).unwrap();
    world.until("the seat has another warden", 60, |world| world.warden(0, 1) != leaver);
}

/// Seats took the bonds, and what is left is not enough for a place in the pool.
#[test]
fn wardens_out_of_the_pool_assign_secrets() {
    let mut world = World::new(config(4, 2), 4);
    world.formed(1);
    for index in 0..4 {
        let spare = world.get::<Registration>(&account(index)).bond;
        let node = world.wardens[index].node.as_mut().unwrap();
        node.change_bond(&world.lez, world.now, Change::TakeBack(spare)).unwrap();
    }
    assert!((0..4).all(|index| world.get::<Registration>(&account(index)).place.is_none()));
    let secrets = world.request(1);
    world.until("the secret is active", 60, |world| world.active(&secrets));
}

#[test]
fn a_closed_cohort_hands_its_secrets_over() {
    let mut config = config(4, 2);
    // Room for two cohorts.
    config.capacity_target = 3 * config.seat_bond / 2;
    let mut world = World::new(config, 12);
    world.formed(2);
    let secrets = world.request(2);
    world.until("the secrets are active", 120, |world| world.active(&secrets));
    let (holder, _) = place(&world, &secrets[0]);
    let heir = 1 - holder;
    let others: Vec<_> = (1..=4).map(|seat| world.warden(heir, seat)).collect();
    let gone = (1..=4).map(|seat| world.warden(holder, seat)).find(|index| !others.contains(index));
    world.wardens[gone.expect("a warden only in the holder")].node = None;
    world.until("the cohort closes", 120, |world| world.cohort(holder).phase == Phase::Closed);
    world.until("the secrets are with the heir", 360, |world| {
        world.active(&secrets) && secrets.iter().all(|id| place(world, id).0 == heir)
    });
    assert_eq!(world.cohort(holder).heirs.last().map(|found| found.cohort), Some(heir));
    for id in &secrets {
        assert_eq!(world.check(id).len(), 4);
    }
    assert!(world.cohort(holder).batches.is_empty());
    assert_eq!(world.audited(world.warden(heir, 1), &secrets[0]), [heir]);
    // Nothing needs the closed cohort's bonds any more.
    world.until("its wardens take their bonds back", 240, |world| {
        let cohort = world.cohort(holder);
        cohort.seats.iter().filter(|warden| warden.standing == Standing::Seated).all(|warden| warden.bond == 0)
    });
}

/// A cohort that closed for want of wardens, with nothing to hand over, comes off the list of capacities, and another is
/// drawn in its place.
#[test]
fn a_closed_cohort_makes_room_for_another() {
    let mut config = config(4, 2);
    config.capacity_target = config.seat_bond / 2;
    let mut world = World::new(config, 8);
    world.formed(1);
    world.tamper(&0, |cohort: &mut Cohort| cohort.phase = Phase::Closed);
    world.until("another cohort forms", 120, |world| {
        let listed = world.get::<Capacities>(&()).0;
        !listed.iter().any(|capacity| capacity.cohort == 0) && world.get::<Head>(&()).cohorts == 2
    });
    world.formed(1);
}
