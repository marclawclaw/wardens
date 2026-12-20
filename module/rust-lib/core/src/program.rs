//! The `wardens` program's instructions: extensions, the beacon, secret requests and their assignment to cohorts.
//!
//! Each takes the store, the LEZ account or program that calls, where that matters, and `now` in milliseconds, which
//! the program holds to its block's time. An instruction that fails leaves a store to throw away.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::{Params, Point, SecretId};

use crate::anchor::{Cohort, Warden};
use crate::draw::point;
use crate::hash::hash;
use crate::store::{Key, Record, Store};
use crate::tokens::Asset;
use crate::AccountId;

/// Cohorts that can hold secrets at a time. Their capacities are one record, which every assignment reads.
pub const MAX_COHORTS: usize = 256;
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
    /// The secret is past the state this instruction is for.
    WrongState,
    /// Not the first beacon value that came into being after the request.
    WrongBeacon,
    /// Not the capacities recorded with the request.
    WrongSnapshot,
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
    /// Who brings entropy for the beacon. A program, except on a devnet.
    pub beacon_source: Caller,
    /// How far ahead of real time the source's timestamps can be, in milliseconds. Two hours for Monero's blocks.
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
}

/// The program's configuration and counters.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Head {
    pub config: Config,
    pub beacons: u64,
    pub requests: u64,
    pub cohorts: u64,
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
    fn digest(&self) -> [u8; 32] {
        hash("capacities", &[&borsh::to_vec(self).expect("writing to memory")])
    }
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
}

impl Record for Secret {
    const TAG: u8 = 4;
    type Id = SecretId;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum State {
    /// Waiting for a beacon value. `capacities` is the digest of [`Capacities`] at `since`, which the assignment goes by.
    Pending { since: u64, capacities: [u8; 32] },
    /// Reserved at a cohort, which has yet to generate it.
    Assigned { cohort: u64 },
    /// Held by the cohort since this run, in this position of its batch. `key` is `P`.
    Active { cohort: u64, run: u64, item: u16, key: [u8; 32] },
}

/// Starts the program, once.
pub fn initialize(store: &mut Store, config: Config) -> Result<(), Error> {
    // The cohorts' capacities must add up without overflow.
    if config.margin <= 100 || !(1..=u128::MAX / MAX_COHORTS as u128).contains(&config.seat_bond) {
        return Err(Error::Invalid);
    }
    if !(config.params.t()..=config.params.n()).contains(&config.quorum.into()) {
        return Err(Error::Invalid);
    }
    store.create(&(), &Head { config, beacons: 0, requests: 0, cohorts: 0 })?;
    store.create(&(), &Capacities::default())
}

/// Anyone may register an extension: it gains power only over the secrets requested under it.
pub fn register_extension(store: &mut Store, extension: &Extension) -> Result<[u8; 32], Error> {
    let declared = 1..=MAX_DECLARED;
    if !declared.contains(&extension.requesters.len()) || !declared.contains(&extension.events.len()) {
        return Err(Error::Invalid);
    }
    let id = hash("extension", &[&borsh::to_vec(extension).expect("writing to memory")]);
    store.create(&id, extension)?;
    Ok(id)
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

/// Adds a cohort that can hold secrets. For the instruction that forms cohorts, once it has checked the draw.
pub fn open_cohort(store: &mut Store, seats: &[Warden]) -> Result<u64, Error> {
    let mut head: Head = store.get(&())?;
    let repeated = seats.iter().enumerate().any(|(i, warden)| {
        seats[..i].iter().any(|other| other.account == warden.account || other.share_key == warden.share_key)
    });
    if seats.len() != head.config.params.n() || repeated {
        return Err(Error::Invalid);
    }
    let mut capacities: Capacities = store.get(&())?;
    if capacities.0.len() >= MAX_COHORTS {
        return Err(Error::Full);
    }
    let cohort = head.cohorts;
    head.cohorts += 1;
    capacities.0.push(Capacity { cohort, free: head.config.seat_bond });
    store.create(&cohort, &Cohort { seats: seats.to_vec(), runs: 0, busy: false })?;
    store.put(&(), &capacities)?;
    store.put(&(), &head)?;
    Ok(cohort)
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
    head.requests += 1;
    let capacities = store.get::<Capacities>(&())?.digest();
    let secret = Secret {
        requester: caller,
        extension: request.extension,
        events: request.events.clone(),
        recipient: *recipient.as_bytes(),
        value: request.value,
        context: request.context,
        reservation,
        state: State::Pending { since: now, capacities },
    };
    store.create(&id, &secret)?;
    store.put(&(), &head)?;
    Ok(id)
}

/// Assigns a pending secret to a cohort. Anyone may post it. While the cohort drawn has room, the outcome does not depend
/// on who posts it or when:
///
/// * The randomness is the first beacon value made more than [`Config::beacon_margin`] after the request. That is the
///   first whose entropy cannot have existed at the request. The next value posted could have: a source waits until its
///   entropy is final, and anyone may have seen it by then.
/// * The odds go by the capacities at the time of the request, in `snapshot`. The present ones could be moved once the
///   beacon is known.
///
/// A cohort drawn that has filled up since is left out and the draw goes on, so whoever reserves that much capacity can
/// force another draw. If none has room, the secret waits as if requested now, and the result is `None`.
pub fn assign(
    store: &mut Store,
    now: u64,
    id: &SecretId,
    beacon: u64,
    snapshot: &Capacities,
) -> Result<Option<u64>, Error> {
    let head: Head = store.get(&())?;
    let mut secret: Secret = store.get(id)?;
    let State::Pending { since, capacities } = secret.state else {
        return Err(Error::WrongState);
    };
    if snapshot.digest() != capacities {
        return Err(Error::WrongSnapshot);
    }
    let after = since.saturating_add(head.config.beacon_margin);
    let randomness: Beacon = store.get(&beacon)?;
    let earlier = beacon.checked_sub(1).map(|earlier| store.get::<Beacon>(&earlier)).transpose()?;
    if randomness.made_at <= after || earlier.is_some_and(|earlier| earlier.made_at > after) {
        return Err(Error::WrongBeacon);
    }

    let seed = hash("assign", &[id, &randomness.value]);
    let mut current: Capacities = store.get(&())?;
    let mut candidates = snapshot.0.clone();
    for k in 0.. {
        let total: u128 = candidates.iter().map(|candidate| candidate.free).sum();
        if total == 0 {
            break;
        }
        let mut rest = point(&seed, k, total);
        let drawn = candidates.iter().position(|candidate| match rest.checked_sub(candidate.free) {
            Some(beyond) => {
                rest = beyond;
                false
            }
            None => true,
        });
        let drawn = candidates.remove(drawn.ok_or(Error::Corrupt)?);
        let room = current.0.iter_mut().find(|c| c.cohort == drawn.cohort && c.free >= secret.reservation);
        if let Some(cohort) = room {
            cohort.free -= secret.reservation;
            secret.state = State::Assigned { cohort: cohort.cohort };
            store.put(&(), &current)?;
            store.put(id, &secret)?;
            return Ok(Some(drawn.cohort));
        }
    }
    secret.state = State::Pending { since: now, capacities: current.digest() };
    store.put(id, &secret)?;
    Ok(None)
}

#[cfg(test)]
mod tests;
