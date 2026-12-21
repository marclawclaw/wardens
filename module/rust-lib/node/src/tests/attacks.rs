//! What a few dishonest seats, strangers and a bad connection could do to a cohort, and no longer can.
use wardens_core::cohort::Phase;
use wardens_core::formation::Ready;

use super::*;
use crate::talk::{deal_id, pack, About, Said};

impl World {
    /// A cohort of 6 that needs 3 to hold a secret and 4 to make one, with everyone in its group.
    fn grouped() -> Self {
        let mut world = World::new(config(6, 3), 6);
        world.formed(1);
        world.until("there is a group", 60, |world| world.wardens.iter().all(|warden| warden.in_group() == 6));
        world
    }

    /// `to` gets this from an address, written to it alone.
    fn give(&mut self, from: Address, to: usize, about: About) {
        for text in pack(&Talk { cohort: 0, about }) {
            self.wardens[to].node.as_mut().unwrap().hear(from, "direct", &text, self.now);
        }
    }

    /// Takes a seat's node out of the cohort, to misuse it.
    fn turn(&mut self, seat: u16) -> (usize, Node) {
        let index = self.warden(0, seat);
        (index, self.wardens[index].node.take().unwrap())
    }

    /// The last run and its round, if it is under way.
    fn dealing(&self) -> Option<(u64, Run, wardens_threshold::Scope, wardens_threshold::Round)> {
        let cohort = self.cohort(0);
        let run = cohort.runs.checked_sub(1).filter(|_| cohort.busy)?;
        let (head, record): (Head, Run) = (self.get(&()), self.get(&(0, run)));
        let keys = cohort.seats.iter().map(|warden| Point::from_bytes(warden.share_key).unwrap()).collect();
        let scope = wardens_core::anchor::scope(&head.config, 0, run, None);
        let recipients = wardens_threshold::Recipients::new(head.config.params, keys).unwrap();
        let round = wardens_threshold::Round::new(scope, record.secrets.clone(), recipients).unwrap();
        Some((run, record, scope, round))
    }

    /// When a seat was summoned by a warden of the cohort, as often as it was. Looks after each step.
    fn summoned(&self, seat: u16) -> Option<u64> {
        let by = (0..6).map(|index| SummonsId { cohort: 0, seat, by: account(index) });
        by.filter_map(|id| Reader(&self.lez).find::<Summons>(&id).unwrap()).map(|summons| summons.since).max()
    }
}

#[test]
fn a_read_that_fails_changes_nothing() {
    let mut world = World::grouped();
    let secrets = world.request(2);
    world.until("the secrets are active", 120, |world| world.active(&secrets));
    for key in [wardens_core::store::key::<Cohort>(&0), wardens_core::store::key::<Run>(&(0, 0))] {
        // Enough for everyone to meet some.
        (0..4).for_each(|_| world.lez.1.borrow_mut().push(key.clone()));
        (0..3).for_each(|_| world.step());
    }
    world.lez.1.borrow_mut().clear();
    assert!(world.wardens.iter().all(|warden| warden.in_group() == 6));
    let more = world.request(1);
    world.until("they make another secret", 120, |world| world.active(&more));
}

#[test]
fn a_seat_cannot_drown_out_the_others() {
    let mut world = World::grouped();
    let (bad, _node) = world.turn(1);
    let secrets = world.request(2);
    let start = world.now;
    while !world.active(&secrets) {
        assert!(world.now < start + 120 * MINUTE, "it stops the cohort");
        let run = world.cohort(0).runs;
        for to in (0..6).filter(|to| *to != bad) {
            for _ in 0..600 {
                world.give(address(bad), to, About::Run { run, said: Said::Want(vec![]) });
            }
            assert!(world.wardens[to].node.as_ref().unwrap().early.len() <= MAX_EARLY);
        }
        world.step();
    }
}

#[test]
fn a_dealer_with_several_deals_is_left_out() {
    let mut world = World::grouped();
    let (bad, mut node) = world.turn(1);
    let secrets = world.request(2);
    let (start, mut done) = (world.now, None);
    while !world.active(&secrets) {
        assert!(world.now < start + 120 * MINUTE, "it stops the cohort");
        if let Some((run, record, scope, round)) = world.dealing().filter(|(run, ..)| done != Some(*run)) {
            done = Some(run);
            for to in (0..6).filter(|to| *to != bad) {
                // Each warden gets others.
                for i in 0..4 {
                    let deal = wardens_threshold::dkg::deal(&round, 1, &mut node.rng).unwrap();
                    let deal = SignedDeal::new(&scope, &record.secrets, deal, &node.key, &mut node.rng).unwrap();
                    if i > 0 {
                        let offer = Said::Accept(vec![deal_id(&deal)]);
                        world.give(address(bad), to, About::Run { run, said: offer });
                    }
                    world.give(address(bad), to, About::Run { run, said: Said::Deal(deal) });
                }
            }
        }
        world.step();
    }
    let Stage::Active { anchor } = world.get::<Run>(&(0, 0)).stage else { panic!("it took more than one run") };
    assert_eq!(anchor.dealers, [2, 3, 4, 5, 6]);
}

/// The dealer gives each warden one deal, and no two the same. Nobody sees the trick before the first offer.
#[test]
fn a_dealer_with_a_deal_for_each_stops_nobody() {
    let mut world = World::grouped();
    let (bad, mut node) = world.turn(1);
    let secrets = world.request(2);
    let (start, mut done) = (world.now, None);
    while !world.active(&secrets) {
        assert!(world.now < start + 120 * MINUTE, "it stops the cohort");
        if let Some((run, record, scope, round)) = world.dealing().filter(|(run, ..)| done != Some(*run)) {
            done = Some(run);
            for to in (0..6).filter(|to| *to != bad) {
                let deal = wardens_threshold::dkg::deal(&round, 1, &mut node.rng).unwrap();
                let deal = SignedDeal::new(&scope, &record.secrets, deal, &node.key, &mut node.rng).unwrap();
                world.give(address(bad), to, About::Run { run, said: Said::Deal(deal) });
            }
        }
        world.step();
    }
    assert_eq!(world.cohort(0).runs, 1);
}

impl World {
    /// A stranger makes a group for each warden, which only that one gets to see, and says that everyone is in it.
    fn fake_groups(&self, each: usize) {
        let started = self.network.started.borrow().clone();
        let name = format!("wardens-{}-0", hex::encode([9; 8]));
        for index in 0..6 {
            let installation = |other| if other == index { started[&address(other)] } else { 999 };
            let members: BTreeMap<_, _> = (0..6).map(|other| ((address(other), installation(other)), 0)).collect();
            for i in 0..each {
                let (id, name) = (format!("a fake {index} {i}"), name.clone());
                self.network.groups.borrow_mut().push(Group { id, name, members: members.clone() });
            }
        }
    }
}

#[test]
fn a_strangers_groups_do_not_split_a_cohort() {
    for each in [1, 20] {
        // Before there is a real one, and after.
        let mut early = World::new(config(6, 3), 6);
        early.formed(1);
        early.fake_groups(each);
        let late = World::grouped();
        late.fake_groups(each);
        for mut world in [early, late] {
            let secrets = world.request(1);
            world.until("the secret is active", 240, |world| world.active(&secrets));
            let status = |warden: &Warden| warden.node.as_ref().unwrap().status().cohorts[0].group.clone().unwrap();
            assert!(world.wardens.iter().all(|warden| !status(warden).starts_with("a fake")));
            let made = world.network.groups.borrow().iter().filter(|group| !group.id.starts_with("a fake")).count();
            assert!(made <= 2, "{made} groups");
        }
    }
}

/// A seat that says nothing in the chat and answers on LEZ at once gets one fee for each time that it was silent.
#[test]
fn a_silent_seat_does_not_live_off_fees() {
    let mut world = World::grouped();
    let (_, mut node) = world.turn(1);
    let (start, mut paid) = (world.now, 0);
    while world.now < start + 600 * MINUTE {
        world.step();
        for by in Reader(&world.lez).list(&inbox(0, 1)).unwrap() {
            let summons = SummonsId { cohort: 0, seat: 1, by };
            node.instruct(&world.lez, world.now, Instruction::Answer { summons, answer: None }).unwrap();
            paid += 1;
        }
    }
    let _ = &mut node;
    assert!((20..=30).contains(&paid), "{paid} fees in 10 hours");
}

#[test]
fn a_warden_answers_everyone_who_summons_it() {
    let mut world = World::grouped();
    let secrets = world.request(2);
    world.until("the secrets are active", 120, |world| world.active(&secrets));
    let by = |i: u16| {
        let mut by = [77; 32];
        by[..2].copy_from_slice(&i.to_le_bytes());
        by
    };
    for i in 0..400 {
        let summon = Instruction::Summon { cohort: 0, seat: 2, secrets: secrets.clone() };
        let (_, message) = prepare(&world.lez, Caller::Account(by(i)), world.now, summon).unwrap();
        world.lez.submit(&by(i), &message).unwrap();
    }
    let start = world.now;
    world.until("it has answered all", 29, |world| Reader(&world.lez).list(&inbox(0, 2)).unwrap().is_empty());
    println!("400 summonses answered in {} s", (world.now - start) / SECOND);
    assert_eq!(world.cohort(0).warden(2).unwrap().standing, Standing::Seated);
}

/// Seat 1 says that it is reached where seat 2 is.
#[test]
fn a_seat_cannot_take_anothers_voice() {
    let mut world = World::new(config(6, 3), 6);
    world.until("all are there", 60, |world| {
        let head: Head = world.get(&());
        head.cohorts == 1 && (1..=6).all(|seat| Reader(&world.lez).find::<Ready>(&(0, seat)).unwrap().is_some())
    });
    let mut ready: Ready = world.get(&(0, 1));
    ready.chat = address(world.warden(0, 2));
    let key = wardens_core::store::key::<Ready>(&(0, 1));
    world.lez.0.borrow_mut().insert(key, borsh::to_vec(&ready).unwrap());
    // Nodes that have read it already start again.
    (0..6).for_each(|index| world.start(index));
    world.formed(1);
    let secrets = world.request(1);
    world.until("the secret is active", 240, |world| world.active(&secrets));
    let start = world.now;
    while world.now < start + 300 * MINUTE {
        world.step();
        assert_eq!(world.summoned(2), None, "it is there");
    }
    assert_eq!(world.cohort(0).warden(2).unwrap().standing, Standing::Seated);
}

#[test]
fn a_secret_that_cannot_be_placed_holds_up_no_other() {
    let mut slow = config(6, 3);
    (slow.generation_time, slow.challenge_time) = (20 * MINUTE, 120 * MINUTE);
    let mut world = World::new(slow, 6);
    world.formed(1);
    let first = world.request(1);
    world.until("there is an anchor", 60, |world| {
        world.dealing().is_some_and(|(_, record, ..)| matches!(record.stage, Stage::Anchored { .. }))
    });
    let start = world.now;
    world.until("its time is over", 60, |world| world.now > start + 25 * MINUTE);
    let next = world.request(1);
    world.until("the next one is assigned", 10, |world| {
        !matches!(world.get::<Secret>(&next[0]).state, State::Pending { .. })
    });
    assert!(!world.active(&first));
    assert_eq!(world.cohort(0).phase, Phase::Open);
}

#[test]
fn strangers_take_no_room() {
    let mut world = World::grouped();
    let long = About::Run { run: 0, said: Said::Want(vec![(1, [0; 32]); 4000]) };
    let part = &pack(&Talk { cohort: 0, about: long })[0];
    let (now, node) = (world.now, world.wardens[0].node.as_mut().unwrap());
    for i in 0..500u16 {
        let mut stranger = [0; 32];
        stranger[..2].copy_from_slice(&i.to_le_bytes());
        node.hear(stranger, "direct", part, now);
    }
    assert_eq!(node.assembly.senders(), 0);
    assert_eq!(node.wardens().len(), 5);
}

#[test]
fn lost_deals_are_given_one_batch_at_a_time() {
    let mut world = World::grouped();
    for _ in 0..3 {
        let secrets = world.request_more(1);
        world.until("the secret is active", 120, |world| world.active(&secrets));
    }
    let (from, to) = (world.warden(0, 1), world.warden(0, 2));
    (0..3).for_each(|run| world.give(address(from), to, About::Lost { run }));
    let given = |world: &World| {
        let sent = world.network.sent.borrow();
        sent.iter()
            .filter(|(sender, _, group, text)| *sender == address(to) && group == "direct" && text.len() > 600)
            .count()
    };
    world.step();
    assert_eq!(given(&world), 6, "the six deals of one run");
}
