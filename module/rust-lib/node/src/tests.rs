//! Whole cohorts of nodes, on a LEZ and a chat that live in memory.
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, Mutex};

use curve25519_dalek::Scalar;
use wardens_core::anchor::{Run, Stage};
use wardens_core::cohort::{Cohort, Standing};
use wardens_core::message::{root_key, run_list, run_record, run_root, seed, Message};
use wardens_core::program::{Action, Beacon, Capacities, Config, EventType, Extension, Request, State};
use wardens_core::store::Key;
use wardens_core::summons::{inbox, Summons, SummonsId};
use wardens_core::tokens::Asset;
use wardens_core::transcript::SignedDeal;
use wardens_threshold::{interpolate_public, Params, Point, PublicKeyPackage};

use super::*;
use crate::ledger::{changes, touched};

const SECOND: u64 = 1000;
const MINUTE: u64 = 60 * SECOND;
const USER: AccountId = [200; 32];

fn config(n: u16, t: u16) -> Config {
    Config {
        program: [9; 32],
        params: Params::new(n, t).unwrap(),
        margin: 150,
        asset: Asset::Native,
        seat_bond: 1_000_000,
        capacity_target: 1,
        draw_time: 60 * MINUTE,
        ready_time: 10 * MINUTE,
        ready_quorum: n.min(t + 2),
        fee: 0,
        fine: 10,
        reward: 25,
        leak_reward: 50,
        summons_fee: 7,
        answer_time: 30 * MINUTE,
        beacon_source: Caller::Account(USER),
        beacon_margin: MINUTE,
        unbonding_time: 120 * MINUTE,
        quorum: t + 1,
        run_time: 60 * MINUTE,
        challenge_time: 30 * MINUTE,
        generation_time: 24 * 60 * MINUTE,
        release_time: 60 * MINUTE,
        event_time: MINUTE,
        event_fee: 3,
    }
}

#[derive(Default)]
struct Lez(RefCell<BTreeMap<Key, Vec<u8>>>, RefCell<Vec<Key>>);

impl Ledger for Lez {
    fn read(&self, key: &Key) -> Result<Option<Vec<u8>>> {
        // Reads that fail, once each.
        let mut failing = self.1.borrow_mut();
        if let Some(place) = failing.iter().position(|known| known == key) {
            failing.remove(place);
            return Err("LEZ does not answer".into());
        }
        Ok(self.0.borrow().get(key).cloned())
    }

    fn submit(&self, account: &AccountId, message: &Message) -> Result<bool> {
        let Message::Execute { caller, now, instruction, claims } = message else { return Err("no".into()) };
        assert_eq!(*caller, Caller::Account(*account));
        let mut records = self.0.borrow_mut();
        let held = |key: &Key| records.get(key).cloned().unwrap_or_default();
        let effects = run_root(&held(&root_key()), *caller, *now, instruction, claims.clone());
        let effects = effects.map_err(|error| format!("reverted: {error:?}"))?;

        // The transaction declares every account it reaches.
        let derive = |program: &AccountId, seed: &[u8; 32]| sha256(&[program, seed]);
        let declared = touched(&[9; 32], &held(&root_key()), account, message, &derive).unwrap();
        assert_eq!((declared[0].account, declared[0].signs), (derive(&[9; 32], &seed(&root_key())), false));
        assert_eq!(declared.iter().filter(|actor| actor.program == [9; 32] && actor.signs).count(), 1);
        for told in &effects.records {
            let account = derive(&[9; 32], &seed(told.record().unwrap()));
            assert!(declared.iter().any(|actor| actor.account == account));
        }

        let mut writes: Vec<_> = effects.head.map(|head| (root_key(), head)).into_iter().collect();
        for told in effects.records {
            let (key, write) = match told {
                Message::Apply { key, expect, write } => {
                    let write = run_record(&held(&key), expect, write);
                    (key, write.expect("the claims are right"))
                }
                Message::List(change) => (change.key.clone(), run_list(&held(&change.key), &change).expect("room")),
                Message::Execute { .. } => unreachable!(),
            };
            writes.extend(write.map(|write| (key, write)));
        }
        let changed = changes(&held(&root_key()), message).unwrap();
        records.extend(writes);
        assert!(!changed.is_empty() && changed.iter().all(|(key, held)| records.get(key) == Some(held)));
        Ok(true)
    }
}

/// An account of Logos Chat, and how many times it started. Groups know the installation, not the account.
type Installation = (Address, u32);

struct Group {
    id: String,
    name: String,
    /// With when each can read.
    members: BTreeMap<Installation, u64>,
}

#[derive(Default)]
struct Network {
    now: Cell<u64>,
    groups: RefCell<Vec<Group>>,
    started: RefCell<BTreeMap<Address, u32>>,
    /// On their way: the sender, the receiver, the group, the text.
    #[allow(clippy::type_complexity)]
    sent: RefCell<VecDeque<(Address, Installation, String, String)>>,
    /// Addresses that cannot be invited.
    broken: RefCell<BTreeMap<Address, ()>>,
    traffic: Cell<usize>,
}

/// How long an invitation takes, as in Logos Chat.
const JOINING: u64 = 2 * MINUTE;

struct Phone(Rc<Network>, Address);

impl Phone {
    fn own(&self) -> Installation {
        (self.1, self.0.started.borrow()[&self.1])
    }
}

impl Chat for Phone {
    fn create(&self, name: &str) -> Result<String> {
        let mut groups = self.0.groups.borrow_mut();
        let id = format!("group {}", groups.len());
        let members = BTreeMap::from([(self.own(), 0)]);
        groups.push(Group { id: id.clone(), name: name.into(), members });
        Ok(id)
    }

    fn groups(&self) -> Result<Vec<(String, String)>> {
        let (groups, now) = (self.0.groups.borrow(), self.0.now.get());
        let own = groups.iter().filter(|group| group.members.get(&self.own()).is_some_and(|from| now >= *from));
        Ok(own.map(|group| (group.id.clone(), group.name.clone())).collect())
    }

    fn members(&self, id: &str) -> Result<Vec<(Address, bool)>> {
        let groups = self.0.groups.borrow();
        let group = groups.iter().find(|group| group.id == id).ok_or("no such group")?;
        Ok(group.members.iter().map(|((address, _), from)| (*address, self.0.now.get() < *from)).collect())
    }

    fn add(&self, id: &str, members: &[Address]) -> Result<()> {
        if members.iter().any(|address| self.0.broken.borrow().contains_key(address)) {
            return Err("an address that cannot be invited".into());
        }
        let mut groups = self.0.groups.borrow_mut();
        let group = groups.iter_mut().find(|group| group.id == id).ok_or("no such group")?;
        if group.members.values().any(|from| self.0.now.get() < *from) {
            return Err("an earlier invitation is under way".into());
        }
        for address in members {
            let installation = (*address, self.0.started.borrow()[address]);
            group.members.entry(installation).or_insert(self.0.now.get() + JOINING);
        }
        Ok(())
    }

    fn send(&self, id: &str, text: &str) -> Result<()> {
        assert!(text.len() < 128 * 1024);
        let (groups, now) = (self.0.groups.borrow(), self.0.now.get());
        let group = groups.iter().find(|group| group.id == id).ok_or("no such group")?;
        assert!(group.members.contains_key(&self.own()));
        let to = group.members.iter().filter(|(to, from)| now >= **from && **to != self.own());
        self.0.sent.borrow_mut().extend(to.map(|(to, _)| (self.1, *to, id.to_owned(), text.to_owned())));
        self.0.traffic.set(self.0.traffic.get() + text.len());
        Ok(())
    }

    fn tell(&self, to: &Address, text: &str) -> Result<()> {
        let to = (*to, self.0.started.borrow()[to]);
        self.0.sent.borrow_mut().push_back((self.1, to, "direct".into(), text.into()));
        Ok(())
    }
}

#[derive(Clone, Default)]
struct Drawer(Arc<Mutex<BTreeMap<String, Vec<u8>>>>);

impl Vault for Drawer {
    fn save(&self, name: &str, contents: &[u8]) -> Result<()> {
        self.0.lock().unwrap().insert(name.into(), contents.into());
        Ok(())
    }

    fn load(&self, name: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.0.lock().unwrap().get(name).cloned())
    }

    fn remove(&self, name: &str) -> Result<()> {
        self.0.lock().unwrap().remove(name);
        Ok(())
    }
}

struct Warden {
    /// `None` while it is off.
    node: Option<Node>,
    drawer: Drawer,
}

impl Warden {
    /// Seats in the group it uses for its first cohort.
    fn in_group(&self) -> usize {
        let status = self.node.as_ref().unwrap().status();
        status.cohorts.first().map_or(0, |cohort| cohort.in_group)
    }
}

struct World {
    lez: Lez,
    network: Rc<Network>,
    wardens: Vec<Warden>,
    now: u64,
    /// Which messages get lost: the sender's and the receiver's index.
    #[allow(clippy::type_complexity)]
    lost: Box<dyn Fn(usize, usize, &str) -> bool>,
    entropy: u8,
}

fn timing() -> Timing {
    Timing {
        turn: 30 * SECOND,
        next: 20 * SECOND,
        gather: MINUTE,
        deal: 5 * MINUTE,
        verify: 3 * MINUTE,
        again: 30 * SECOND,
        check_in: 5 * MINUTE,
        silence: 20 * MINUTE,
        group: 8 * MINUTE,
        settle: 2 * MINUTE,
        keep: 12 * 60 * MINUTE,
    }
}

fn account(index: usize) -> AccountId {
    [index as u8 + 1; 32]
}

fn address(index: usize) -> Address {
    [index as u8 + 101; 32]
}

impl World {
    fn new(config: Config, wardens: usize) -> Self {
        let now = 1_000_000 * SECOND;
        let mut world = Self {
            lez: Lez::default(),
            network: Rc::default(),
            wardens: (0..wardens).map(|_| Warden { node: None, drawer: Drawer::default() }).collect(),
            now,
            lost: Box::new(|_, _, _| false),
            entropy: 0,
        };
        let bond = 3 * config.least_stake();
        world.user(Instruction::Initialize(config));
        for index in 0..wardens {
            world.start(index);
            let node = world.wardens[index].node.as_mut().unwrap();
            node.register(&world.lez, now, bond).unwrap();
        }
        world
    }

    fn start(&mut self, index: usize) {
        *self.network.started.borrow_mut().entry(address(index)).or_default() += 1;
        let drawer = Box::new(self.wardens[index].drawer.clone());
        let node = Node::new(account(index), address(index), timing(), drawer).unwrap();
        self.wardens[index].node = Some(node);
    }

    fn user(&self, instruction: Instruction) -> Outcome {
        let (outcome, message) = prepare(&self.lez, Caller::Account(USER), self.now, instruction).unwrap();
        self.lez.submit(&USER, &message).unwrap();
        outcome
    }

    fn get<R: wardens_core::store::Record>(&self, id: &R::Id) -> R {
        Reader(&self.lez).get(id).unwrap()
    }

    /// Some seconds pass, and every node looks around once.
    fn step(&mut self) {
        self.now += 10 * SECOND;
        self.network.now.set(self.now);
        // A block of some other chain every minute.
        if self.now.is_multiple_of(MINUTE) {
            self.entropy = self.entropy.wrapping_add(1);
            self.user(Instruction::PostBeacon { entropy: [self.entropy; 32], made_at: self.now });
        }
        let sent: Vec<_> = self.network.sent.borrow_mut().drain(..).collect();
        for (from, (to, installation), group, text) in sent {
            let (from, index) = (usize::from(from[0]) - 101, usize::from(to[0]) - 101);
            if self.network.started.borrow()[&to] != installation || (self.lost)(from, index, &text) {
                continue;
            }
            if let Some(node) = &mut self.wardens[index].node {
                node.hear(address(from), &group, &text, self.now);
            }
        }
        for (index, warden) in self.wardens.iter_mut().enumerate() {
            if let Some(node) = &mut warden.node {
                node.tick(&self.lez, &Phone(self.network.clone(), address(index)), self.now);
            }
        }
    }

    /// Goes on until `done`, for at most some minutes.
    fn until(&mut self, what: &str, minutes: u64, done: impl Fn(&Self) -> bool) {
        let end = self.now + minutes * MINUTE;
        while !done(self) {
            if self.now > end {
                for (index, warden) in self.wardens.iter().enumerate() {
                    let Some(node) = &warden.node else { continue };
                    println!("== {index}: {:?}", node.status());
                    node.events().for_each(|event| println!("{}: {}", event.at / SECOND, event.what));
                }
                panic!("{what}: not in {minutes} minutes");
            }
            self.step();
        }
    }

    fn cohort(&self, number: u64) -> Cohort {
        self.get(&number)
    }

    fn formed(&mut self, count: u64) {
        let open = |world: &Self| {
            let head: Head = world.get(&());
            let phases = (0..head.cohorts).map(|number| world.cohort(number).phase);
            phases.filter(|phase| *phase == wardens_core::cohort::Phase::Open).count() as u64 == count
        };
        self.until("a cohort forms", 60, open);
    }

    /// The warden in a seat.
    fn warden(&self, cohort: u64, seat: u16) -> usize {
        usize::from(self.cohort(cohort).warden(seat).unwrap().account[0]) - 1
    }

    fn request(&self, count: usize) -> Vec<SecretId> {
        self.request_from(0, count)
    }

    /// More secrets, with contexts that were not used yet.
    fn request_more(&self, count: usize) -> Vec<SecretId> {
        self.request_from(self.get::<Head>(&()).requests as usize, count)
    }

    fn request_from(&self, first: usize, count: usize) -> Vec<SecretId> {
        let event = |action| EventType { action, raiser: Caller::Account(USER) };
        let events = [Action::Release, Action::Derive, Action::Retire].map(event).to_vec();
        let extension = Extension { requesters: vec![Caller::Account(USER)], events };
        let known = prepare(&self.lez, Caller::Account(USER), 0, Instruction::RegisterExtension(extension.clone()));
        if let Ok((_, message)) = known {
            self.lez.submit(&USER, &message).unwrap();
        }
        let id = wardens_core::store::key::<Extension>(&[0; 32]);
        let extension = self.lez.0.borrow().keys().find(|key| key[0] == id[0]).unwrap()[1..].try_into().unwrap();
        let recipient = EncryptionSecret::random(&mut ChaCha20Rng::seed_from_u64(7)).public().eighth();
        let request = |i| {
            let request = Request {
                extension,
                events: vec![0, 1, 2],
                recipient,
                value: 1000,
                context: [i as u8; 32],
                payer: USER,
                capacities: self.get::<Capacities>(&()).digest(),
            };
            let Outcome::Id(id) = self.user(Instruction::RequestSecret(request)) else { unreachable!() };
            id
        };
        (first..first + count).map(request).collect()
    }

    fn active(&self, secrets: &[SecretId]) -> bool {
        secrets.iter().all(|id| matches!(self.get::<Secret>(id).state, State::Active { .. }))
    }

    /// The wardens that have their shares of an active secret. Any `t` of them hold it.
    fn check(&mut self, id: &SecretId) -> Vec<u16> {
        let State::Active { cohort, run, item, key } = self.get::<Secret>(id).state else { panic!("not active") };
        let head: Head = self.get(&());
        let mut shares = BTreeMap::new();
        for warden in &mut self.wardens {
            let Some(node) = &mut warden.node else { continue };
            let Some(mut member) = node.cohorts.remove(&cohort) else { continue };
            if node.load_batch(&Reader(&self.lez), &head, cohort, &mut member, run).is_ok() {
                let batch = &member.batches[&run];
                assert_eq!(batch.transcript.keys[usize::from(item)], key);
                shares.insert(member.seat, batch.keys[usize::from(item)].clone());
            }
            node.cohorts.insert(cohort, member);
        }
        // In the exponent: nobody puts the secret together.
        let holders: Vec<u16> = shares.keys().copied().collect();
        let t = head.config.params.t();
        assert!(holders.len() >= t);
        for seats in [&holders[..t], &holders[holders.len() - t..]] {
            // The package names every seat, and only these count.
            let any = &shares[&seats[0]];
            let public = |seat: u16| (seat.try_into().unwrap(), *shares.get(&seat).unwrap_or(any).verifying_share());
            let all = (1..=head.config.params.n() as u16).map(public).collect();
            let package = PublicKeyPackage::new(all, *any.verifying_key(), Some(t as u16));
            assert_eq!(*interpolate_public(&package, seats).unwrap().as_bytes(), key);
        }
        holders
    }
}

#[test]
fn sixteen_wardens_make_sixty_four_secrets() {
    let mut world = World::new(config(16, 11), 20);
    world.formed(1);
    let secrets = world.request(64);
    let start = world.now;
    world.until("the secrets are active", 120, |world| world.active(&secrets));
    println!("active after {} minutes, {} KB sent", (world.now - start) / MINUTE, world.network.traffic.get() / 1024);
    let record = world.cohort(0);
    assert_eq!((record.runs, record.busy), (1, false));
    let Stage::Active { anchor } = world.get::<Run>(&(0, 0)).stage else { panic!() };
    assert_eq!(anchor.dealers.len(), 16, "all of them dealt");
    for id in [&secrets[0], &secrets[63]] {
        assert_eq!(world.check(id).len(), 16);
    }
    // Nothing else happens while all is well: nobody is summoned, and everyone is still heard.
    let records = world.lez.0.borrow().clone();
    world.until("time passes", 200, |world| world.now > start + 180 * MINUTE);
    let changed: Vec<_> = world
        .lez
        .0
        .borrow()
        .iter()
        .filter(|(key, held)| records.get(*key) != Some(held))
        .collect::<Vec<_>>()
        .iter()
        .map(|(key, _)| key[0])
        .collect();
    let quiet = [wardens_core::store::key::<Head>(&())[0], wardens_core::store::key::<Beacon>(&0)[0]];
    assert!(changed.iter().all(|tag| quiet.contains(tag)), "{changed:?}");
    assert!(world.wardens.iter().all(|warden| warden
        .drawer
        .0
        .lock()
        .unwrap()
        .keys()
        .all(|name| !name.starts_with("deal"))));
}

#[test]
fn wardens_that_restart_take_their_part_again() {
    let mut world = World::new(config(6, 3), 6);
    world.formed(1);
    let secrets = world.request(3);
    let dealing = |world: &World| {
        let record = world.cohort(0);
        record.busy && matches!(world.get::<Run>(&(0, record.runs - 1)).stage, Stage::Dealing { .. })
    };
    world.until("the run starts", 30, dealing);
    world.step();
    // Two restart right after they have dealt. Their groups are gone.
    let deals: Vec<_> = (0..2).map(|index| world.wardens[index].drawer.load("deal-0-0").unwrap().unwrap()).collect();
    (0..2).for_each(|index| world.start(index));
    world.step();
    for (index, deal) in deals.iter().enumerate() {
        assert_eq!(world.wardens[index].drawer.load("deal-0-0").unwrap().as_ref(), Some(deal), "the same deal");
    }
    world.until("the secrets are active", 120, |world| world.active(&secrets));
    let back = |world: &World| world.wardens.iter().all(|w| w.in_group() == 6);
    world.until("everyone is back", 30, back);
    assert!(world.check(&secrets[0]).len() >= 4);

    // All of them at once: there is no group left to be let into.
    (0..6).for_each(|index| world.start(index));
    world.until("there is another group", 60, back);
    let more = world.request(1);
    world.until("they make another secret", 120, |world| world.active(&more));
    assert_eq!(world.check(&more[0]).len(), 6);
}

#[test]
fn a_warden_that_goes_silent_loses_its_seat() {
    let mut world = World::new(config(6, 3), 6);
    world.formed(1);
    let secrets = world.request(2);
    world.until("the secrets are active", 120, |world| world.active(&secrets));
    let gone = world.warden(0, 2);
    world.wardens[gone].node = None;
    let start = world.now;
    world.until("the seat is lost", 120, |world| world.cohort(0).warden(2).unwrap().standing == Standing::Lost);
    // It was last heard at most one check-in before.
    assert!(world.now - start >= (20 - 5 + 30) * MINUTE, "it had its time");
    assert_eq!(world.cohort(0).seats.iter().filter(|warden| warden.standing == Standing::Seated).count(), 5);
    assert!(world.get::<Registration>(&account(gone)).away);

    // One whose messages get lost is asked on LEZ, shows its shares there, and stays.
    let mute = world.warden(0, 3);
    world.lost = Box::new(move |from, _, _| from == mute);
    let answered = |world: &World| {
        let by = (0..6).map(|index| SummonsId { cohort: 0, seat: 3, by: account(index) });
        by.filter_map(|id| Reader(&world.lez).find::<Summons>(&id).unwrap()).any(|summons| summons.over)
    };
    world.until("it is summoned, and answers", 120, answered);
    assert!(Reader(&world.lez).list(&inbox(0, 3)).unwrap().is_empty());
    assert_eq!(world.cohort(0).warden(3).unwrap().standing, Standing::Seated);

    // The lost one comes back to the pool, but not to its seat.
    world.start(gone);
    world.until("it is back", 10, |world| !world.get::<Registration>(&account(gone)).away);
    assert_eq!(world.cohort(0).warden(2).unwrap().standing, Standing::Lost);
}

impl World {
    /// Has a seat of cohort 0 deal a wrong share to another in the next run. It signs what it deals.
    fn cheat(&mut self, dealer: u16, victim: u16) {
        let run = self.cohort(0).runs;
        self.until("the run is about to start", 60, |world| {
            let status = world.wardens[world.warden(0, dealer)].node.as_ref().unwrap().status();
            status.cohorts[0].waiting > 0
        });
        let index = self.warden(0, dealer);
        // It is off until the run has started.
        let node = self.wardens[index].node.take();
        self.until("the run starts", 60, |world| world.cohort(0).runs > run);
        let record: Run = self.get(&(0, run));
        let head: Head = self.get(&());
        let keys = self.cohort(0).seats.iter().map(|w| Point::from_bytes(w.share_key).unwrap()).collect();
        let scope = wardens_core::anchor::scope(&head.config, 0, run, None);
        let recipients = wardens_threshold::Recipients::new(head.config.params, keys).unwrap();
        let round = wardens_threshold::Round::new(scope, record.secrets.clone(), recipients).unwrap();
        let mut node = node.unwrap();
        let mut deal = wardens_threshold::dkg::deal(&round, dealer, &mut node.rng).unwrap();
        deal.secrets[1].shares[usize::from(victim) - 1].0 += Scalar::ONE;
        let signed = SignedDeal::new(&scope, &record.secrets, deal, &node.key, &mut node.rng).unwrap();
        self.wardens[index].drawer.save(&format!("deal-0-{run}"), &borsh::to_vec(&signed).unwrap()).unwrap();
        self.wardens[index].node = Some(node);
    }
}

#[test]
fn a_bad_dealer_is_left_out() {
    let mut world = World::new(config(6, 3), 6);
    world.formed(1);
    let secrets = world.request(2);
    world.cheat(4, 5);
    world.until("the secrets are active", 120, |world| world.active(&secrets));
    let record = world.cohort(0);
    let Stage::Active { anchor } = world.get::<Run>(&(0, record.runs - 1)).stage else { panic!() };
    assert_eq!(anchor.dealers, [1, 2, 3, 5, 6]);
    assert_eq!(world.check(&secrets[1]).len(), 6, "it still gets its own shares");
}

/// The others never hear that a warden got a wrong share. It tells LEZ.
#[test]
fn a_wrong_share_that_was_anchored_is_challenged() {
    let mut world = World::new(config(6, 3), 6);
    world.formed(1);
    let secrets = world.request(2);
    let victim = world.warden(0, 5);
    world.cheat(4, 5);
    // Its deal comes through, and nothing after.
    world.lost = Box::new(move |from, _, text| from == victim && text.len() < 600);
    world.until("the dealer pays", 120, |world| world.cohort(0).warden(4).unwrap().standing == Standing::Excluded);
    let record = world.cohort(0);
    assert_eq!(record.seats.iter().filter(|warden| warden.standing == Standing::Excluded).count(), 1);
    assert_eq!(record.phase, wardens_core::cohort::Phase::Closed);
    assert!(!world.active(&secrets));
    world.lost = Box::new(|_, _, _| false);
    // Another cohort makes the secrets.
    world.until("the secrets are active", 240, |world| world.active(&secrets));
    world.check(&secrets[1]);
}

#[test]
fn an_address_that_does_not_work_keeps_nobody_else_out() {
    let mut world = World::new(config(6, 3), 6);
    world.network.broken.borrow_mut().insert(address(3), ());
    world.formed(1);
    let secrets = world.request(1);
    world.until("the secrets are active", 240, |world| world.active(&secrets));
    let Stage::Active { anchor } = world.get::<Run>(&(0, world.cohort(0).runs - 1)).stage else { panic!() };
    assert_eq!(anchor.dealers.len(), 5);
    // It may have got its shares, which takes no group.
    assert!(world.check(&secrets[0]).len() >= 5);
}

#[test]
fn a_draw_with_wardens_away_still_forms() {
    let mut world = World::new(config(6, 3), 6);
    world.wardens[1].node = None;
    world.formed(1);
    let record = world.cohort(0);
    let away = record.seats.iter().position(|warden| warden.account == account(1)).unwrap();
    assert!(world.get::<Registration>(&account(1)).away);
    assert_eq!(record.seats[away].standing, Standing::Seated, "it keeps its seat");
    let secrets = world.request(1);
    world.until("the secrets are active", 120, |world| world.active(&secrets));
    assert_eq!(world.check(&secrets[0]).len(), 5);
}

/// What a stranger says counts for nothing, even about the cohort's runs.
#[test]
fn only_seats_are_heard() {
    let mut world = World::new(config(4, 2), 5);
    world.formed(1);
    let outsider = (0..5).find(|index| world.cohort(0).seats.iter().all(|warden| warden.account != account(*index)));
    let outsider = address(outsider.unwrap());
    let index = world.warden(0, 1);
    world.until("there is a group", 30, |world| {
        world.wardens[index].node.as_ref().unwrap().status().cohorts[0].in_group == 4
    });
    let before = world.wardens[index].node.as_ref().unwrap().status().cohorts[0].heard.clone();
    let say = |node: &mut Node, about| {
        talk::pack(&Talk { cohort: 0, about }).iter().for_each(|text| node.hear(outsider, "direct", text, 0));
    };
    let mut run = world.wardens[index].node.take().unwrap();
    say(&mut run, talk::About::Here);
    say(&mut run, talk::About::LetMeIn);
    run.tick(&world.lez, &Phone(world.network.clone(), address(index)), world.now);
    assert_eq!(run.status().cohorts[0].heard, before);
    assert!(run.early.is_empty());
}

#[test]
fn a_warden_that_missed_a_run_gets_its_shares() {
    let mut world = World::new(config(6, 3), 6);
    world.formed(1);
    let secrets = world.request(2);
    world.until("there is a group", 30, |world| world.wardens.iter().all(|warden| warden.in_group() == 6));
    let index = world.warden(0, 2);
    world.wardens[index].node = None;
    world.until("the secrets are active", 120, |world| world.active(&secrets));
    assert_eq!(world.check(&secrets[0]), [1, 3, 4, 5, 6]);
    world.start(index);
    world.until("it has its shares", 30, |world| {
        world.wardens[index].drawer.0.lock().unwrap().keys().any(|name| name.starts_with("batch"))
    });
    assert_eq!(world.check(&secrets[0]).len(), 6);
}

mod attacks;
mod audits;
mod lifecycle;
mod releases;

/// LEZ, where another request gets into a block before each of the first few messages.
struct Busy<'a> {
    world: &'a World,
    request: Request,
    left: Cell<usize>,
}

impl Ledger for Busy<'_> {
    fn read(&self, key: &Key) -> Result<Option<Vec<u8>>> {
        self.world.lez.read(key)
    }

    fn submit(&self, account: &AccountId, message: &Message) -> Result<bool> {
        if self.left.get() == 0 {
            return self.world.lez.submit(account, message);
        }
        self.left.set(self.left.get() - 1);
        self.world.user(Instruction::RequestSecret(self.request.clone()));
        Ok(false)
    }
}

/// A request is for the state that it was made from. If that changes, it is made anew.
#[test]
fn a_request_that_others_overtake_is_made_again() {
    let world = World::new(config(4, 2), 4);
    let requesters = vec![Caller::Account(USER), Caller::Account(account(0))];
    let event = EventType { action: Action::Retire, raiser: Caller::Account(USER) };
    let Outcome::Id(extension) =
        world.user(Instruction::RegisterExtension(Extension { requesters, events: vec![event] }))
    else {
        unreachable!()
    };
    let recipient = EncryptionSecret::random(&mut ChaCha20Rng::seed_from_u64(7)).public().eighth();
    let capacities = world.get::<Capacities>(&()).digest();
    let request =
        Request { extension, events: vec![0], recipient, value: 1000, context: [1; 32], payer: account(0), capacities };
    let node = world.wardens[0].node.as_ref().unwrap();
    let ask = |left| {
        let lez = Busy { world: &world, request: Request { payer: USER, ..request.clone() }, left: Cell::new(left) };
        node.instruct_new(&lez, || world.now, &Instruction::RequestSecret(request.clone()))
    };
    let Ok(Outcome::Id(id)) = ask(3) else { unreachable!() };
    assert_eq!(world.get::<Secret>(&id).requester, Caller::Account(account(0)));
    assert_eq!(world.get::<Head>(&()).requests, 4);
    assert_eq!(ask(TRIES), Err(OVERTAKEN.into()));
}
