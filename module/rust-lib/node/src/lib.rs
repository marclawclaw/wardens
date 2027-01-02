//! A warden's work: it follows the program's records, talks with its cohorts in Logos Chat, and does what is due.
//!
//! [`Node::tick`] looks at everything once and acts; whoever runs the node calls it every few seconds. It keeps almost
//! nothing between calls that it could not find again: LEZ says what is to be done, and the [`Vault`] has the share key
//! and the deals behind each secret. So a node can stop at any time and go on later.
#![forbid(unsafe_code)]

pub mod audit;
mod cohorts;
mod duties;
pub mod ledger;
mod moves;
mod release;
mod run;
pub mod talk;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use wardens_core::bond::{self, Registration};
use wardens_core::message::{Instruction, Outcome};
use wardens_core::pool::{Node as Root, Pool};
use wardens_core::program::{Caller, Capacities, Head, Secret};
use wardens_core::AccountId;
use wardens_threshold::{share_key, EncryptionSecret, SecretId};

use cohorts::Membership;
use ledger::{prepare, Ledger, Reader};
use release::Sighting;
use talk::{About, Assembly, Talk};

/// An account's address in Logos Chat.
pub type Address = [u8; 32];

/// What went wrong, for the log. Whatever it was, the node tries again.
pub type Result<T, E = String> = std::result::Result<T, E>;

/// A cohort's chat.
pub trait Chat {
    /// Makes a group with nobody else in it. Returns its id.
    fn create(&self, name: &str) -> Result<String>;
    /// The groups this node can write to, as id and name.
    fn groups(&self) -> Result<Vec<(String, String)>>;
    /// Who is in a group, with whether they are still to be let in.
    fn members(&self, group: &str) -> Result<Vec<(Address, bool)>>;
    /// Invites members. If one cannot be invited, none is.
    fn add(&self, group: &str, members: &[Address]) -> Result<()>;
    fn send(&self, group: &str, text: &str) -> Result<()>;
    /// Writes to one account alone.
    fn tell(&self, to: &Address, text: &str) -> Result<()>;
}

/// Where a node keeps its files. What is saved must survive a crash.
pub trait Vault {
    fn save(&self, name: &str, contents: &[u8]) -> Result<()>;
    fn load(&self, name: &str) -> Result<Option<Vec<u8>>>;
    fn remove(&self, name: &str) -> Result<()>;
}

/// When a node does things, in milliseconds. Wardens need not agree on these.
#[derive(Clone, Debug)]
pub struct Timing {
    /// Where any warden could act, one does, and the next takes over after this long.
    pub turn: u64,
    /// The same where wardens write to one record of LEZ after another. Some blocks' time.
    pub next: u64,
    /// How long a cohort waits for more secrets before it starts a run with fewer than fit.
    pub gather: u64,
    /// How long to wait for deals, from a run's start.
    pub deal: u64,
    /// How long to wait for what the others found wrong in them, after that.
    pub verify: u64,
    /// Before asking again for something that did not come.
    pub again: u64,
    /// How often a warden checks in with its cohorts.
    pub check_in: u64,
    /// How long another warden may be silent before it is summoned on LEZ. Some check-ins' time.
    pub silence: u64,
    /// How long to wait for a cohort's group before making another.
    pub group: u64,
    /// How long LEZ must have shown an event before this warden gives its part. Longer than a block takes to be final.
    pub settle: u64,
    /// How long this warden still looks after an event that is over, should LEZ replace its block after all. Then it
    /// deletes its shares of a run of which no secret is left.
    pub keep: u64,
}

impl Default for Timing {
    fn default() -> Self {
        const MINUTE: u64 = 60_000;
        Self {
            turn: MINUTE,
            next: MINUTE / 2,
            gather: 2 * MINUTE,
            deal: 10 * MINUTE,
            verify: 5 * MINUTE,
            again: MINUTE,
            check_in: 10 * MINUTE,
            silence: 60 * MINUTE,
            group: 15 * MINUTE,
            settle: 10 * MINUTE,
            keep: 24 * 60 * MINUTE,
        }
    }
}

/// Something the node did, or could not do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Event {
    pub at: u64,
    pub what: String,
}

/// Events kept for whoever asks.
const MAX_EVENTS: usize = 200;
/// A request names the capacities as they are now.
fn latest(ledger: &dyn Ledger, instruction: &Instruction) -> Result<Instruction> {
    let mut instruction = instruction.clone();
    if let Instruction::RequestSecret(request) = &mut instruction {
        request.capacities = Reader(ledger).get::<Capacities>(&())?.digest();
    }
    Ok(instruction)
}

/// Times a user's instruction is made, if others' keep coming first.
const TRIES: usize = 10;
const OVERTAKEN: &str = "something else changed on LEZ first";
/// Messages of each seat kept for later, because they are about a run that this node has not seen on LEZ yet.
const MAX_EARLY: usize = 8;
/// Pools kept, for a draw that goes by an earlier one.
const MAX_POOLS: usize = 4;

pub struct Node {
    /// The account that bonds and signs.
    account: AccountId,
    /// Its account in Logos Chat.
    chat: Address,
    key: EncryptionSecret,
    /// What secrets can be released to, for this node to open.
    recipient: EncryptionSecret,
    timing: Timing,
    vault: Box<dyn Vault + Send>,
    rng: ChaCha20Rng,
    /// Cohorts looked at for a seat of this warden, and those that have one.
    looked: u64,
    cohorts: BTreeMap<u64, Membership>,
    /// Requests by number, as far as they have been read. Those that are active at another cohort are left out.
    requests: u64,
    secrets: BTreeMap<u64, (SecretId, Secret)>,
    /// Events by number, as far as they have been read.
    events_read: u64,
    /// Those of them that may still be replaced.
    unsettled: BTreeMap<u64, Sighting>,
    /// Secrets whose events are over, to be read again.
    changed: BTreeSet<SecretId>,
    /// The latest pools, by their roots.
    pools: VecDeque<(Root, Pool)>,
    assembly: Assembly,
    early: VecDeque<(Address, Talk)>,
    /// When something was first seen to be due, and when it was last tried.
    due: BTreeMap<String, u64>,
    tried: BTreeMap<String, u64>,
    events: VecDeque<Event>,
    lineage: moves::Lineage,
    /// Each secret's request number, for those that come to one of this warden's cohorts later.
    numbers: BTreeMap<SecretId, u64>,
}

const KEY_FILE: &str = "share-key";
const RECIPIENT_FILE: &str = "recipient-key";

/// The key in a file of the vault, or a new one if there is none.
fn own_key(vault: &dyn Vault, file: &str, rng: &mut ChaCha20Rng) -> Result<EncryptionSecret> {
    if let Some(bytes) = vault.load(file)? {
        let key = bytes.try_into().ok().and_then(EncryptionSecret::from_bytes);
        return key.ok_or_else(|| format!("the file {file} holds no key"));
    }
    let key = EncryptionSecret::random(rng);
    vault.save(file, &*key.to_bytes())?;
    Ok(key)
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

/// Who goes first at something, differently for each: the place of `index` among `count`.
fn rank(what: &str, index: usize, count: usize) -> u64 {
    let hash = sha256(&[b"turn", what.as_bytes()]);
    let offset = u64::from_le_bytes(hash[..8].try_into().expect("8 bytes"));
    (index as u64 + offset % count as u64) % count as u64
}

impl Node {
    /// `account` signs on LEZ, and `chat` is this warden's address in Logos Chat. The share key is the vault's, or a new
    /// one if it has none.
    pub fn new(account: AccountId, chat: Address, timing: Timing, vault: Box<dyn Vault + Send>) -> Result<Self> {
        let mut rng = ChaCha20Rng::from_entropy();
        let key = own_key(&*vault, KEY_FILE, &mut rng)?;
        let recipient = own_key(&*vault, RECIPIENT_FILE, &mut rng)?;
        Ok(Self {
            account,
            chat,
            key,
            recipient,
            timing,
            vault,
            rng,
            looked: 0,
            cohorts: BTreeMap::new(),
            requests: 0,
            secrets: BTreeMap::new(),
            events_read: 0,
            unsettled: BTreeMap::new(),
            changed: BTreeSet::new(),
            pools: VecDeque::new(),
            assembly: Assembly::default(),
            early: VecDeque::new(),
            due: BTreeMap::new(),
            tried: BTreeMap::new(),
            events: VecDeque::new(),
            lineage: moves::Lineage::default(),
            numbers: BTreeMap::new(),
        })
    }

    /// Takes in a message from Logos Chat. `from` is the sender, which Logos Chat vouches for, and `group` where it came.
    ///
    /// Anyone can write to this warden. Only who has a seat with it is listened to, and no seat can take up the room of
    /// another.
    pub fn hear(&mut self, from: Address, group: &str, text: &str, now: u64) {
        if from == self.chat || !self.knows(&from) {
            return;
        }
        let Some(talk) = self.assembly.take(from, text) else { return };
        match talk.about {
            About::Ask { of, run } => return self.take_ask(from, of, run),
            About::Row { of, run, row } => return self.take_row(of, run, row),
            _ => {}
        }
        let Some(member) = self.cohorts.get_mut(&talk.cohort) else { return };
        member.hear_in(&from, group, now);
        if let Some(talk) = member.hear(&from, talk, now) {
            let known = self.early.iter().filter(|(other, early)| *other == from && early.cohort == talk.cohort);
            if known.count() < MAX_EARLY {
                self.early.push_back((from, talk));
            }
        }
    }

    /// Whose messages this node takes in.
    pub fn wardens(&self) -> BTreeSet<Address> {
        let partners = self.cohorts.values().flat_map(|member| member.partners.iter().copied());
        let addresses = self.cohorts.values().flat_map(Membership::addresses).chain(partners);
        addresses.filter(|address| *address != self.chat).collect()
    }

    /// Looks at everything once, and does what is due.
    pub fn tick(&mut self, ledger: &dyn Ledger, chat: &dyn Chat, now: u64) {
        if let Err(error) = self.try_tick(ledger, chat, now) {
            self.note(now, error);
        }
    }

    fn try_tick(&mut self, ledger: &dyn Ledger, chat: &dyn Chat, now: u64) -> Result<()> {
        let reader = Reader(ledger);
        let head: Head = reader.get(&())?;
        let own: Option<Registration> = reader.find(&self.account)?;
        self.follow_cohorts(&reader, &head, now)?;
        self.follow_events(&reader, &head, now)?;
        self.follow_requests(&reader, &head)?;
        self.listen(now);
        // One thing that fails must not keep the others from being done.
        let steps = [
            self.join_in(&reader, &head, own.as_ref(), now),
            self.form_cohorts(&reader, &head, own.as_ref(), now),
            self.place_secrets(&reader, &head, own.as_ref(), now),
        ];
        let numbers: Vec<_> = self.cohorts.keys().copied().collect();
        let mut failed: Vec<_> = steps.into_iter().filter_map(Result::err).collect();
        for number in numbers {
            failed.extend(self.serve(&reader, chat, &head, number, now));
        }
        failed.extend(self.exchange_rows(&reader, &head, chat, now).err());
        failed.into_iter().for_each(|error| self.note(now, error));
        let day = 24 * 3_600_000;
        self.due.retain(|_, since| now.saturating_sub(*since) < day);
        self.tried.retain(|_, since| now.saturating_sub(*since) < day);
        Ok(())
    }

    fn note(&mut self, at: u64, what: String) {
        // The same over and over tells nothing new.
        if self.events.iter().rev().take(16).any(|event| event.what == what) {
            return;
        }
        if self.events.len() == MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(Event { at, what });
    }

    pub fn events(&self) -> impl Iterator<Item = &Event> {
        self.events.iter()
    }

    /// Whether it is this warden's turn at something that any of `count` could do: the first at once, and each next one
    /// [`Timing::turn`] later.
    fn my_turn(&mut self, what: &str, index: usize, count: usize, turn: u64, now: u64) -> bool {
        let since = *self.due.entry(what.into()).or_insert(now);
        now >= since.saturating_add(rank(what, index, count).saturating_mul(turn))
    }

    /// The same among all wardens of the pool, and those with a seat: seats can take so much bond that the pool is empty.
    fn my_turn_in_pool(&mut self, what: &str, head: &Head, own: Option<&Registration>, now: u64) -> bool {
        let index = match own.and_then(|own| own.place) {
            Some(place) => place.slot.into(),
            // Without a slot, two can have the same turn. Then LEZ takes what the first of them sends.
            None if self.cohorts.values().any(|member| member.record.seat(&self.account).is_ok()) => {
                usize::from(u16::from_le_bytes([self.account[0], self.account[1]]))
            }
            None => return false,
        };
        self.my_turn(what, index, head.slots as usize, self.timing.turn, now)
    }

    /// Whether something was not tried for `wait`. If so, it counts as tried now.
    fn try_again(&mut self, what: &str, wait: u64, now: u64) -> bool {
        if self.tried.get(what).is_some_and(|last| now < last.saturating_add(wait)) {
            return false;
        }
        self.tried.insert(what.into(), now);
        true
    }

    /// Sends an instruction in this warden's name. It says what it did in the log.
    fn act(&mut self, ledger: &dyn Ledger, now: u64, what: &str, instruction: Instruction) -> Result<Outcome> {
        // Whatever made it fail may be gone in a moment, but not at once.
        if !self.try_again(&format!("send {what}"), self.timing.next / 2, now) {
            return Err(format!("{what}: waiting before another try"));
        }
        let outcome = self.instruct(ledger, now, instruction).map_err(|error| format!("{what}: {error}"))?;
        self.note(now, what.into());
        Ok(outcome)
    }

    /// Sends any instruction in this warden's name.
    pub fn instruct(&self, ledger: &dyn Ledger, now: u64, instruction: Instruction) -> Result<Outcome> {
        let (outcome, message) = prepare(ledger, Caller::Account(self.account), now, instruction)?;
        if !ledger.submit(&self.account, &message)? {
            return Err(OVERTAKEN.into());
        }
        Ok(outcome)
    }

    /// Sends an instruction that makes something new, as [`Node::instruct`]. If others' come first and change what it is
    /// about, it is made again for how things are then.
    pub fn instruct_new(
        &self,
        ledger: &dyn Ledger,
        now: impl Fn() -> u64,
        instruction: &Instruction,
    ) -> Result<Outcome> {
        for _ in 1..TRIES {
            let instruction = latest(ledger, instruction)?;
            let (outcome, message) = prepare(ledger, Caller::Account(self.account), now(), instruction)?;
            if ledger.submit(&self.account, &message)? {
                return Ok(outcome);
            }
            ledger.refresh();
        }
        self.instruct(ledger, now(), latest(ledger, instruction)?)
    }

    /// The pool as it is now.
    fn pool(&self, reader: &Reader) -> Result<Pool> {
        reader.run(|store| bond::pool(store))
    }

    /// Becomes a warden, with `bond`.
    pub fn register(&mut self, ledger: &dyn Ledger, now: u64, bond: u128) -> Result<()> {
        let reader = Reader(ledger);
        let program = reader.get::<Head>(&())?.config.program;
        let pool = self.pool(&reader)?;
        let vacant = pool.vacant().ok_or("the pool is full")?;
        let proof = pool.prove(&[vacant]).map_err(|error| format!("{error:?}"))?.1.remove(0);
        let possession = share_key::prove(&[&program, &self.account], &self.key, &mut self.rng);
        let key = self.key.public().eighth();
        self.instruct(ledger, now, Instruction::Register { key, possession, bond, proof }).map(drop)
    }

    /// Puts more up, or asks for some back.
    pub fn change_bond(&mut self, ledger: &dyn Ledger, now: u64, change: Change) -> Result<()> {
        let reader = Reader(ledger);
        let head: Head = reader.get(&())?;
        let mut own: Registration = reader.get(&self.account)?;
        let instruction = match change {
            Change::Add(amount) => {
                own.bond = own.bond.saturating_add(amount);
                let proof = self.place_proof(&reader, &head, &own)?;
                Instruction::AddBond { amount, proof }
            }
            Change::TakeBack(amount) => {
                own.unbonding = Some(bond::Unbonding { amount, ready: 0 });
                let proof = self.place_proof(&reader, &head, &own)?;
                Instruction::Unbond { amount, proof }
            }
            Change::Collect => Instruction::CollectBond,
        };
        self.instruct(ledger, now, instruction).map(drop)
    }

    /// The proof that moves this warden to where `own` puts it.
    fn place_proof(&self, reader: &Reader, head: &Head, own: &Registration) -> Result<wardens_core::pool::Proof> {
        let mut pool = self.pool(reader)?;
        own.proof(&head.config, &self.account, &mut pool).map_err(|error| format!("{error:?}"))
    }

    /// Where this warden is in its work.
    pub fn status(&self) -> Status {
        let cohorts =
            self.cohorts.iter().map(|(&number, member)| member.status(number, self.account, &self.secrets)).collect();
        Status {
            account: hex::encode(self.account),
            chat: hex::encode(self.chat),
            share_key: hex::encode(self.key.public().eighth()),
            recipient_key: hex::encode(self.recipient.public().eighth()),
            cohorts,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Change {
    Add(u128),
    TakeBack(u128),
    Collect,
}

#[derive(Clone, Debug, Serialize)]
pub struct Status {
    pub account: String,
    pub chat: String,
    /// As it is registered.
    pub share_key: String,
    /// As a request or an event names it, for a release that this node is to open.
    pub recipient_key: String,
    pub cohorts: Vec<CohortStatus>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CohortStatus {
    pub cohort: u64,
    pub seat: u16,
    pub phase: String,
    /// Whether this warden still has the seat, and whether it asked for another to take it.
    pub seated: bool,
    pub leaving: bool,
    /// The chat this warden uses, if there is one.
    pub group: Option<String>,
    /// Seats in that group, this one included, and those of them that were heard there lately.
    pub in_group: usize,
    pub heard_in_group: usize,
    /// When each seat was last heard, by seat. `None` for this one and for seats never heard.
    pub heard: BTreeMap<u16, Option<u64>>,
    /// The run under way.
    pub run: Option<RunStatus>,
    /// Secrets the cohort holds.
    pub active: usize,
    /// Secrets it has yet to make.
    pub waiting: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct RunStatus {
    pub run: u64,
    pub secrets: usize,
    pub deals: usize,
    pub verdicts: usize,
    pub stage: String,
}
