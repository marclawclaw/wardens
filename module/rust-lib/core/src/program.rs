//! The `wardens` program's instructions: extensions, the beacon, secret requests and their assignment to cohorts.
//!
//! Each takes the store, the LEZ account or program that calls, where that matters, and `now` in milliseconds, which
//! the program holds to its block's time. An instruction that fails leaves a store to throw away.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::{Params, Point, SecretId};

use crate::anchor::{Run, Stage};
use crate::bond::PoolRoot;
use crate::cohort::{Cohort, Phase};
use crate::draw::point;
use crate::formation::Formation;
use crate::hash::hash;
use crate::pool::Node;
use crate::store::{Key, Payment, Record, Store};
use crate::tokens::Asset;
use crate::AccountId;

/// Cohorts that can hold secrets at a time. Their capacities are one record, which every assignment reads.
pub const MAX_COHORTS: usize = 256;
/// How far a block's time may be past a message's `now`, in milliseconds. A program cannot read the time, so it makes the
/// transaction valid only for blocks in `now..now + MAX_CLOCK_SKEW`.
pub const MAX_CLOCK_SKEW: u64 = 120_000;
/// Callers an extension lets request secrets, and event types it declares.
pub const MAX_DECLARED: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The run needs a record the message does not carry.
    NotLoaded(Key),
    NotFound,
    Exists,
    /// A record does not decode.
    Corrupt,
    /// The caller may not do this.
    Forbidden,
    /// An instruction's contents make no sense.
    Invalid,
    /// The value at risk is more than any cohort could cover.
    TooMuch,
    /// Every cohort place is taken.
    Full,
    /// The bond is too small, or not free.
    Bond,
    /// A cohort is being drawn, and registrations do not change until that is over.
    Frozen,
    /// The secret is past the state this instruction is for.
    WrongState,
    /// Not the first beacon value that came into being after the request.
    WrongBeacon,
    /// Not the draw that the pool and the beacon give.
    WrongDraw,
    /// The proof is not for the warden's place in the pool as it is now.
    WrongPlace,
    /// The challenge does not show a fault.
    Unfounded,
}

/// Who calls an instruction. A program's id is an account like any other, and whoever deployed it may hold that account's
/// key, so a signature by it is not a call from the program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Caller {
    /// An account that signed the transaction.
    Account(AccountId),
    /// A LEZ program that sent the message.
    Program(AccountId),
}

impl Caller {
    /// The account that signed. For what only people do.
    pub(crate) fn account(self) -> Result<AccountId, Error> {
        match self {
            Self::Account(account) => Ok(account),
            Self::Program(_) => Err(Error::Forbidden),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Config {
    /// This deployment's account, so that ids differ between deployments.
    pub program: AccountId,
    pub params: Params,
    /// `m`, how much more than the value at risk colluders lose, in percent. Above 100.
    pub margin: u16,
    /// What bonds are made of.
    pub asset: Asset,
    /// What each seat of a cohort puts up from its warden's bond. It covers that cohort's secrets and nothing else.
    pub seat_bond: u128,
    /// New cohorts are drawn while the cohorts together have less of their seats' bonds free than this, counting one seat
    /// for each.
    pub capacity_target: u128,
    /// How long a draw may take from its start, the wait for the beacon included, in milliseconds. Longer than
    /// `beacon_margin`, and shorter than `unbonding_time`.
    pub draw_time: u64,
    /// How long drawn wardens have to say that they are here, in milliseconds.
    pub ready_time: u64,
    /// How many of them must be. At least `quorum`, and `t + 2` where there are that many seats.
    pub ready_quorum: u16,
    /// What a request pays, in millionths of the value it declares. Without it, requests could fill a cohort so that a
    /// secret drawn to it goes elsewhere.
    pub fee: u32,
    /// What a warden pays for being away when it is drawn or summoned.
    pub fine: u128,
    /// The part of a fine or of a seat's bond that goes to whoever showed the fault, in percent. The rest stays with the
    /// program, so that a warden which shows its own fault still loses.
    pub reward: u8,
    /// What it costs to summon a warden. It should cover the warden's answer.
    pub summons_fee: u128,
    /// How long a warden has to answer a summons, in milliseconds.
    pub answer_time: u64,
    /// Who brings entropy for the beacon. A program, except on a devnet.
    pub beacon_source: Caller,
    /// How far ahead of real time the source's timestamps can be, in milliseconds: as far as the source's own clock may run
    /// ahead.
    pub beacon_margin: u64,
    /// How long a bond stays after its warden asks for it back, in milliseconds. Longer than any draw that can count on it
    /// takes to be made.
    pub unbonding_time: u64,
    /// The acceptances that make an anchor a run's. At least `t`, so that one is from an honest warden while fewer than
    /// `t` collude.
    pub quorum: u16,
    /// How long a run may take to get its anchor, in milliseconds.
    pub run_time: u64,
    /// How long an anchor can be challenged, in milliseconds.
    pub challenge_time: u64,
    /// How long a cohort has to start the run that makes a secret, from its assignment, in milliseconds. Long enough for a
    /// few runs to fail.
    pub generation_time: u64,
    /// How long a cohort has to give `t` parts after an event, in milliseconds.
    pub release_time: u64,
    /// How much more it has for every event raised before and still to be expected under way, in milliseconds. What it
    /// takes the cohort to give `t` parts and close the event.
    pub event_time: u64,
    /// What a warden earns for its part in an event. It should cover the transaction. Whoever raises an event pays it for
    /// every seat, and gets back what nobody earned.
    pub event_fee: u128,
    /// What whoever shows that it has a warden's share gets of the warden's bond, in percent. The more it is, the less any
    /// two wardens can trust each other to pool their shares. At 100, a warden can show its own from another account to get
    /// its bond out before its time.
    pub leak_reward: u8,
}

impl Config {
    /// The least a warden can be drawn with: a seat's bond, and a fine on top.
    pub fn least_stake(&self) -> u128 {
        self.seat_bond.saturating_add(self.fine)
    }

    fn sound(&self) -> bool {
        let (n, t) = (self.params.n(), self.params.t());
        // The cohorts' capacities must add up without overflow.
        self.margin > 100
            && (1..=u128::MAX / MAX_COHORTS as u128).contains(&self.seat_bond)
            && self.seat_bond.checked_add(self.fine).is_some()
            && self.event_fee.checked_mul(n as u128).is_some()
            && (t..=n).contains(&self.quorum.into())
            && (n.min(t + 2).max(self.quorum.into())..=n).contains(&self.ready_quorum.into())
            && self.beacon_margin.saturating_add(MAX_CLOCK_SKEW) < self.draw_time
            && self.draw_time < self.unbonding_time
            && self.fee <= MILLION
            && self.reward <= 100
            && self.leak_reward <= 100
    }
}

const MILLION: u32 = 1_000_000;

/// `percent` of `amount`, rounded down.
pub(crate) fn part(amount: u128, percent: u8) -> u128 {
    let percent = u128::from(percent);
    amount / 100 * percent + amount % 100 * percent / 100
}

/// The program's configuration and counters.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Head {
    pub config: Config,
    pub beacons: u64,
    pub requests: u64,
    /// Events raised, by all secrets' policies.
    pub events: u64,
    pub cohorts: u64,
    /// What the program keeps of fees, fines and bonds. Nothing spends it yet.
    pub kept: u128,
    /// A secret found no cohort with room since the last one formed.
    pub short: bool,
    /// Slots of the pool that ever had a warden, the first ones. [`crate::bond::SlotOwner`] says whose they are.
    pub slots: u32,
}

impl Head {
    pub(crate) fn keep(&mut self, amount: u128) {
        self.kept = self.kept.saturating_add(amount);
    }
}

impl Record for Head {
    const TAG: u8 = 0;
    type Id = ();
}

/// What an application adds to Wardens. Its id is its hash, so it never changes and nobody can take another's.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Extension {
    /// Who may request secrets under it.
    pub requesters: Vec<Caller>,
    pub events: Vec<EventType>,
}

impl Record for Extension {
    const TAG: u8 = 1;
    type Id = [u8; 32];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct EventType {
    pub action: Action,
    /// The only one that may raise it.
    pub raiser: Caller,
}

/// What an event makes a cohort do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Action {
    /// Release the secret to the recipient fixed when it was requested.
    Release,
    /// Release it to a recipient that the raising program names.
    ReleaseToNamed,
    /// Compute `s·H` for a point the raising program names.
    Derive,
    /// Delete it.
    Retire,
}

impl Action {
    /// Whether the secret goes to someone.
    pub fn releases(self) -> bool {
        matches!(self, Self::Release | Self::ReleaseToNamed)
    }
}

/// A beacon value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Beacon {
    pub value: [u8; 32],
    /// When its entropy came into being by the source's clock, or an earlier value's if that claimed to be later. So it
    /// never goes back.
    pub made_at: u64,
}

impl Record for Beacon {
    const TAG: u8 = 2;
    type Id = u64;
}

/// How much of its seat bond a cohort has not reserved. The same for each of its seats, since a secret reserves the
/// same of each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Capacity {
    pub cohort: u64,
    pub free: u128,
}

/// The capacities of the cohorts that take secrets.
#[derive(Clone, Debug, Default, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Capacities(pub Vec<Capacity>);

impl Record for Capacities {
    const TAG: u8 = 3;
    type Id = ();
}

impl Capacities {
    pub fn digest(&self) -> [u8; 32] {
        hash("capacities", &[&borsh::to_vec(self).expect("writing to memory")])
    }

    /// Keeps these capacities for an assignment to go by, under their digest.
    pub(crate) fn keep(&self, store: &mut Store, now: u64) -> Result<[u8; 32], Error> {
        let digest = self.digest();
        let known = store.find::<Snapshot>(&digest)?;
        // One that comes back after a while is new again.
        if known.is_none_or(|known| now >= known.made.saturating_add(SNAPSHOT_LIFE / 2)) {
            store.put(&digest, &Snapshot { capacities: self.clone(), made: now })?;
        }
        Ok(digest)
    }

    /// Writes them, with their snapshot. Returns its digest.
    pub(crate) fn save(&self, store: &mut Store, now: u64) -> Result<[u8; 32], Error> {
        store.put(&(), self)?;
        self.keep(store, now)
    }
}

/// How long a request may name a snapshot of the capacities after it was made, or since they were last seen to be the
/// same. A request names one, and need not read the capacities themselves: every assignment changes them, and a request
/// that claimed them would not get through while secrets are being assigned. The requester chooses among the snapshots
/// of the last minutes, before the beacon value that decides is known.
pub const SNAPSHOT_LIFE: u64 = 10 * 60_000;

/// The capacities as they were at some time, by their digest.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Snapshot {
    pub capacities: Capacities,
    pub made: u64,
}

impl Record for Snapshot {
    const TAG: u8 = 16;
    type Id = [u8; 32];
}

/// The secret that a request was for, by the request's number, so that wardens find it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Requested(pub SecretId);

impl Record for Requested {
    const TAG: u8 = 15;
    type Id = u64;
}

/// What a requester asks for.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Request {
    pub extension: [u8; 32],
    /// The release policy: which of the extension's event types apply, by position, in order.
    pub events: Vec<u8>,
    /// The recipient's key, as [`Point::eighth`] gives it.
    pub recipient: [u8; 32],
    /// Value at risk, in the bond's asset.
    pub value: u128,
    /// The requester's own reference.
    pub context: [u8; 32],
    /// The account that pays the fee. It signs the payment, whoever the requester is.
    pub payer: AccountId,
    /// The digest of a [`Snapshot`] of the capacities from the last [`SNAPSHOT_LIFE`], which the draw goes by.
    pub capacities: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Secret {
    pub requester: Caller,
    pub extension: [u8; 32],
    pub events: Vec<u8>,
    /// The recipient's key, a point of the prime-order subgroup.
    pub recipient: [u8; 32],
    pub value: u128,
    pub context: [u8; 32],
    /// What it reserves of each seat's bond.
    pub reservation: u128,
    pub state: State,
    /// How the cohort it was last assigned to was drawn.
    pub drawn: Option<Drawn>,
    /// The last event that its policy let someone raise. Each names the one before it.
    pub last: Option<u64>,
}

impl Record for Secret {
    const TAG: u8 = 4;
    type Id = SecretId;
}

/// What an assignment went by: the capacities of `since`, by the digest of their [`Snapshot`], and a beacon value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Drawn {
    pub since: u64,
    pub capacities: [u8; 32],
    pub beacon: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum State {
    /// Waiting for a beacon value. `capacities` names the [`Snapshot`] of `since`, which the assignment goes by.
    Pending { since: u64, capacities: [u8; 32] },
    /// Reserved at a cohort `since` then, which has yet to generate it. `run` is the last that tried.
    Assigned { cohort: u64, since: u64, run: Option<u64> },
    /// Held by the cohort since this run, in this position of its batch. `key` is `P`.
    Active { cohort: u64, run: u64, item: u16, key: [u8; 32] },
    /// Released, or retired. The cohort holds it no more, and its wardens delete their shares.
    Over { cohort: u64, run: u64, item: u16, key: [u8; 32] },
}

/// Starts the program, once.
pub fn initialize(store: &mut Store, now: u64, config: Config) -> Result<(), Error> {
    if !config.sound() {
        return Err(Error::Invalid);
    }
    store.create(
        &(),
        &Head { config, beacons: 0, requests: 0, events: 0, cohorts: 0, kept: 0, short: false, slots: 0 },
    )?;
    store.create(&(), &Capacities::default())?;
    Capacities::default().keep(store, now)?;
    store.create(&(), &PoolRoot(Node::empty()))?;
    store.create(&(), &Formation::None)
}

/// Anyone may register an extension: it gains power only over the secrets requested under it.
pub fn register_extension(store: &mut Store, extension: &Extension) -> Result<[u8; 32], Error> {
    let declared = 1..=MAX_DECLARED;
    if !declared.contains(&extension.requesters.len()) || !declared.contains(&extension.events.len()) {
        return Err(Error::Invalid);
    }
    let id = extension.id();
    store.create(&id, extension)?;
    Ok(id)
}

impl Extension {
    /// What secrets name it by.
    pub fn id(&self) -> [u8; 32] {
        hash("extension", &[&borsh::to_vec(self).expect("writing to memory")])
    }
}

/// Adds a beacon value. `made_at` is when the entropy came into being by the source's clock, such as a block's
/// timestamp. The source passes on every piece of entropy once, in order: one that could skip some would choose.
pub fn post_beacon(
    store: &mut Store,
    caller: Caller,
    now: u64,
    entropy: &[u8; 32],
    made_at: u64,
) -> Result<u64, Error> {
    let mut head: Head = store.get(&())?;
    if caller != head.config.beacon_source {
        return Err(Error::Forbidden);
    }
    // A time further ahead would hold for every later value too, and make old entropy pass for new.
    if made_at > now.saturating_add(head.config.beacon_margin) {
        return Err(Error::Invalid);
    }
    let number = head.beacons;
    let made_at = match number.checked_sub(1) {
        Some(last) => made_at.max(store.get::<Beacon>(&last)?.made_at),
        None => made_at,
    };
    let value = hash("beacon", &[&head.config.program, &number.to_le_bytes(), entropy]);
    store.create(&number, &Beacon { value, made_at })?;
    head.beacons += 1;
    store.put(&(), &head)?;
    Ok(number)
}

/// The beacon value `number`, if it is the first whose entropy cannot have existed at `since`. A source waits until its
/// entropy is final, and anyone may have seen it by then, so the first value posted after `since` would not do. And
/// `since` is what a message said the time was, which may be [`MAX_CLOCK_SKEW`] ago.
pub fn first_beacon_after(store: &Store, config: &Config, number: u64, since: u64) -> Result<Beacon, Error> {
    let after = since.saturating_add(config.beacon_margin).saturating_add(MAX_CLOCK_SKEW);
    let beacon: Beacon = store.get(&number)?;
    let earlier = number.checked_sub(1).map(|earlier| store.get::<Beacon>(&earlier)).transpose()?;
    if beacon.made_at <= after || earlier.is_some_and(|earlier| earlier.made_at > after) {
        return Err(Error::WrongBeacon);
    }
    Ok(beacon)
}

/// What a secret worth `value` reserves of each seat's bond, so that any `t` seats lose at least `margin` percent of it.
pub fn reservation(config: &Config, value: u128) -> Result<u128, Error> {
    let covered = value.checked_mul(config.margin.into()).ok_or(Error::TooMuch)?;
    Ok(covered.div_ceil(100 * config.params.t() as u128))
}

/// A requester asks for a secret. It waits for [`assign`].
pub fn request_secret(store: &mut Store, caller: Caller, now: u64, request: &Request) -> Result<SecretId, Error> {
    let mut head: Head = store.get(&())?;
    let extension: Extension = store.get(&request.extension)?;
    if !extension.requesters.contains(&caller) {
        return Err(Error::Forbidden);
    }
    let ordered = request.events.windows(2).all(|pair| pair[0] < pair[1]);
    let declared = request.events.iter().all(|&event| usize::from(event) < extension.events.len());
    if request.events.is_empty() || !ordered || !declared || request.value == 0 {
        return Err(Error::Invalid);
    }
    let recipient = Point::from_eighth(request.recipient).filter(|key| !key.is_identity()).ok_or(Error::Invalid)?;
    let reservation = reservation(&head.config, request.value)?;
    if reservation > head.config.seat_bond {
        return Err(Error::TooMuch);
    }
    let contents = borsh::to_vec(&(caller, request)).expect("writing to memory");
    let id = hash("secret", &[&head.config.program, &head.requests.to_le_bytes(), &contents]);
    store.create(&head.requests, &Requested(id))?;
    head.requests += 1;
    let fee = request.value.checked_mul(head.config.fee.into()).ok_or(Error::TooMuch)?.div_ceil(MILLION.into());
    head.keep(fee);
    store.pay(Payment::In { from: request.payer, amount: fee });
    let snapshot: Snapshot = store.get(&request.capacities)?;
    // An older one is good if it is what there is now. That reads what assignments change, but they are not under way.
    if now >= snapshot.made.saturating_add(SNAPSHOT_LIFE) {
        let current: Capacities = store.get(&())?;
        if current.digest() != request.capacities {
            return Err(Error::WrongState);
        }
        current.keep(store, now)?;
    }
    let capacities = request.capacities;
    let secret = Secret {
        requester: caller,
        extension: request.extension,
        events: request.events.clone(),
        recipient: *recipient.as_bytes(),
        value: request.value,
        context: request.context,
        reservation,
        state: State::Pending { since: now, capacities },
        drawn: None,
        last: None,
    };
    store.create(&id, &secret)?;
    store.put(&(), &head)?;
    Ok(id)
}

/// The cohorts in the order in which they are drawn for a secret, by what room each had when it began to wait.
pub fn order(id: &SecretId, beacon: &Beacon, capacities: Capacities) -> impl Iterator<Item = u64> {
    let seed = hash("assign", &[id, &beacon.value]);
    let mut candidates = capacities.0;
    (0..).map_while(move |k| {
        let total: u128 = candidates.iter().map(|candidate| candidate.free).sum();
        if total == 0 {
            return None;
        }
        let mut rest = point(&seed, k, total);
        let drawn = candidates.iter().position(|candidate| match rest.checked_sub(candidate.free) {
            Some(beyond) => {
                rest = beyond;
                false
            }
            None => true,
        });
        Some(candidates.remove(drawn?).cohort)
    })
}

/// Assigns a pending secret to a cohort. Anyone may post it. While the cohort drawn has room, the outcome does not depend
/// on who posts it or when:
///
/// * The randomness is the first beacon value whose entropy cannot have existed at the request.
/// * The odds go by the capacities at the time of the request. The present ones could be moved once the beacon is known.
///
/// A cohort drawn that has filled up or closed since is left out and the draw goes on. Whoever wants to force that pays the
/// fee for as much capacity, or loses enough seats to close the cohort. If no cohort has room, the secret waits as if
/// requested now, and the result is `None`.
pub fn assign(store: &mut Store, now: u64, id: &SecretId, beacon: u64) -> Result<Option<u64>, Error> {
    let mut secret: Secret = store.get(id)?;
    let State::Pending { since, capacities } = secret.state else {
        return Err(Error::WrongState);
    };
    let drawn = Drawn { since, capacities, beacon };
    let (cohort, current) = draw_cohort(store, now, id, &drawn, secret.reservation)?;
    secret.state = match cohort {
        Some(cohort) => {
            secret.drawn = Some(drawn);
            State::Assigned { cohort, since: now, run: None }
        }
        None => State::Pending { since: now, capacities: current.digest() },
    };
    store.put(id, &secret)?;
    Ok(cohort)
}

/// Finds a cohort with room for `needed` of each seat's bond, and sets that aside. `id` is what the order goes by. Returns
/// the capacities as they are after, and no cohort if none has room.
pub(crate) fn draw_cohort(
    store: &mut Store,
    now: u64,
    id: &[u8; 32],
    drawn: &Drawn,
    needed: u128,
) -> Result<(Option<u64>, Capacities), Error> {
    let mut head: Head = store.get(&())?;
    let randomness = first_beacon_after(store, &head.config, drawn.beacon, drawn.since)?;
    let mut current: Capacities = store.get(&())?;
    let snapshot = store.get::<Snapshot>(&drawn.capacities)?.capacities;
    for cohort in order(id, &randomness, snapshot) {
        let Some(position) = current.0.iter().position(|capacity| capacity.cohort == cohort) else { continue };
        // First what needs no other record: there can be many full cohorts.
        if current.0[position].free < needed {
            continue;
        }
        if store.get::<Cohort>(&cohort)?.phase != Phase::Open {
            // Whatever closed it left it in the list, so as not to depend on a record that changes all the time.
            current.0.remove(position);
            continue;
        }
        current.0[position].free -= needed;
        current.save(store, now)?;
        return Ok((Some(cohort), current));
    }
    head.short = true;
    store.put(&(), &head)?;
    current.save(store, now)?;
    Ok((None, current))
}

/// Anyone has a secret that its cohort did not make wait for another, as if requested now: if the cohort is closed, or if it
/// let [`Config::generation_time`] pass.
///
/// A cohort that made no other secrets in that time either closes. One that did only had too much to do, which whoever
/// requests many secrets can bring about.
pub fn reassign(store: &mut Store, now: u64, id: &SecretId) -> Result<(), Error> {
    let config = store.get::<Head>(&())?.config;
    let mut secret: Secret = store.get(id)?;
    let State::Assigned { cohort, since, run } = secret.state else { return Err(Error::WrongState) };
    let mut holder: Cohort = store.get(&cohort)?;
    if let Some(run) = run {
        // It may yet make the secret.
        if !matches!(store.get::<Run>(&(cohort, run))?.stage, Stage::Failed { .. }) {
            return Err(Error::WrongState);
        }
    }
    if holder.phase != Phase::Closed {
        if now < since.saturating_add(config.generation_time) {
            return Err(Error::WrongState);
        }
        if now >= holder.made.saturating_add(config.generation_time) {
            holder.close();
            store.put(&cohort, &holder)?;
        }
    }
    let capacities = if holder.phase == Phase::Closed {
        unlist(store, now, cohort)?
    } else {
        let mut capacities: Capacities = store.get(&())?;
        let own = capacities.0.iter_mut().find(|capacity| capacity.cohort == cohort).ok_or(Error::Corrupt)?;
        own.free = own.free.checked_add(secret.reservation).ok_or(Error::Corrupt)?;
        capacities.save(store, now)?
    };
    secret.state = State::Pending { since: now, capacities };
    store.put(id, &secret)
}

/// What room a closed cohort had left does not count any more.
pub(crate) fn unlist(store: &mut Store, now: u64, cohort: u64) -> Result<[u8; 32], Error> {
    let mut capacities: Capacities = store.get(&())?;
    capacities.0.retain(|capacity| capacity.cohort != cohort);
    capacities.save(store, now)
}

/// Anyone takes a closed cohort off the list of capacities, where it keeps the place of another.
pub fn retire_cohort(store: &mut Store, now: u64, cohort: u64) -> Result<(), Error> {
    if store.get::<Cohort>(&cohort)?.phase != Phase::Closed {
        return Err(Error::WrongState);
    }
    unlist(store, now, cohort).map(|_| ())
}

#[cfg(test)]
mod tests;
