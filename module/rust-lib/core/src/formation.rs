//! Forming cohorts, one at a time:
//!
//! 1. When the cohorts have little room left, anyone starts a draw, which fixes the pool.
//! 2. With the first beacon value made after that, anyone posts the draw. Each warden drawn gets its seat.
//! 3. For a while the wardens drawn say that they are here.
//! 4. Anyone closes the formation. With enough wardens here the cohort takes secrets; otherwise it is void. Whoever was
//!    not here pays a fine and leaves the pool. It keeps its seat in a cohort that forms: if others took the seats of
//!    absent wardens, an attacker would get more of them.
//!
//! One at a time, because a draw counts on bonds that are in the pool, and the pool changes to match the new seats only
//! in the last step.
//!
//! From when the draw may be posted until the end, no registration and no place in the pool changes: see
//! [`check_unfrozen`]. Steps 2 and 4 need those of every warden drawn as they are, so one that does not like the draw
//! could otherwise keep changing its own until the draw is too late.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::Seat;

use crate::bond::{self, PoolRoot, Registration};
use crate::cohort::{Cohort, Former, Phase, Standing, Warden, MAX_FORMER};
use crate::draw;
use crate::hash::hash;
use crate::pool::{Node, Pool, Proof};
use crate::program::{first_beacon_after, Caller, Capacities, Capacity, Config, Error, Head, MAX_COHORTS};
use crate::store::{Record, Store};
use crate::AccountId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Formation {
    None,
    /// For the draw from `pool`, as it was at `since`.
    Waiting {
        since: u64,
        pool: Node,
        /// The seat of a cohort that the draw is to fill again. If there is none, it is for a new cohort.
        seat: Option<(u64, Seat)>,
    },
    /// For this cohort's wardens to say that they are here.
    Gathering {
        cohort: u64,
    },
}

impl Record for Formation {
    const TAG: u8 = 10;
    type Id = ();
}

/// A warden drawn says when it was here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Ready {
    pub by: AccountId,
    pub at: u64,
    /// Its account's address in Logos Chat. Nothing on LEZ checks it.
    pub chat: [u8; 32],
}

impl Record for Ready {
    const TAG: u8 = 12;
    /// The cohort and the seat. One record each, so that wardens do not get in each other's way.
    type Id = (u64, Seat);
}

/// Whether registrations may change now. They may not while a formation needs them as they are.
pub(crate) fn check_unfrozen(store: &Store, config: &Config, now: u64) -> Result<(), Error> {
    let frozen = match store.get::<Formation>(&())? {
        Formation::None => false,
        Formation::Waiting { since, .. } => {
            (since.saturating_add(config.beacon_margin)..since.saturating_add(config.draw_time)).contains(&now)
        }
        Formation::Gathering { .. } => true,
    };
    if frozen {
        return Err(Error::Frozen);
    }
    Ok(())
}

/// Anyone starts a draw, when the cohorts together have less room than [`Config::capacity_target`], or when a secret found
/// none with enough. One that nobody
/// could finish, because the pool is too small or no beacon value came, can be started over.
pub fn start_draw(store: &mut Store, now: u64) -> Result<(), Error> {
    let Head { config, short, .. } = store.get(&())?;
    check_vacant(store, &config, now)?;
    let capacities: Capacities = store.get(&())?;
    if capacities.0.len() >= MAX_COHORTS {
        return Err(Error::Full);
    }
    if !short && capacities.0.iter().map(|capacity| capacity.free).sum::<u128>() >= config.capacity_target {
        return Err(Error::WrongState);
    }
    let pool = store.get::<PoolRoot>(&())?.0;
    store.put(&(), &Formation::Waiting { since: now, pool, seat: None })
}

/// Whether a draw may be started: none is under way, or nobody finished it in time.
fn check_vacant(store: &Store, config: &Config, now: u64) -> Result<(), Error> {
    match store.get::<Formation>(&())? {
        Formation::None => Ok(()),
        Formation::Waiting { since, .. } if now >= since.saturating_add(config.draw_time) => Ok(()),
        _ => Err(Error::WrongState),
    }
}

/// Whether a draw may fill this seat again. Each time, all secrets must have been dealt anew since the last, so that no
/// two who have left have shares of the same batch.
fn check_replaceable(cohort: &Cohort, seat: Seat) -> Result<(), Error> {
    let warden = cohort.warden(seat)?;
    let vacant = warden.standing == Standing::Lost || warden.leaving && warden.standing == Standing::Seated;
    let able = cohort.phase == Phase::Open && !cohort.busy && cohort.settled() && cohort.former.len() < MAX_FORMER;
    if !vacant || !able {
        return Err(Error::WrongState);
    }
    Ok(())
}

/// Anyone starts the draw of a new warden for the seat of one that is lost or wants to leave. One at a time, with the
/// draws of cohorts.
pub fn start_replacement(store: &mut Store, now: u64, cohort: u64, seat: Seat) -> Result<(), Error> {
    let config = store.get::<Head>(&())?.config;
    check_vacant(store, &config, now)?;
    check_replaceable(&store.get(&cohort)?, seat)?;
    let pool = store.get::<PoolRoot>(&())?.0;
    store.put(&(), &Formation::Waiting { since: now, pool, seat: Some((cohort, seat)) })
}

/// What the draw for a seat goes by.
pub fn seat_seed(cohort: u64, seat: Seat, beacon: &[u8; 32]) -> [u8; 32] {
    hash("seat-draw", &[&cohort.to_le_bytes(), &seat.to_le_bytes(), beacon])
}

/// Anyone posts the draw for a seat: the first warden drawn that has none in the cohort, with the proofs that
/// [`draw::prove_other`] gives for [`seat_seed`]. It has the seat at once, and its shares once the cohort has dealt them.
/// `place` is for its place in the pool.
pub fn replace(store: &mut Store, now: u64, beacon: u64, proofs: &[Proof], place: &Proof) -> Result<AccountId, Error> {
    let mut head: Head = store.get(&())?;
    let config = head.config.clone();
    let Formation::Waiting { since, pool, seat: Some((cohort, seat)) } = store.get(&())? else {
        return Err(Error::WrongState);
    };
    if now >= since.saturating_add(config.draw_time) {
        return Err(Error::WrongState);
    }
    let randomness = first_beacon_after(store, &config, beacon, since)?;
    let mut holder: Cohort = store.get(&cohort)?;
    check_replaceable(&holder, seat)?;
    let seated: Vec<_> = holder.seats.iter().map(|warden| warden.account).collect();
    let account = draw::verify_other(&pool, &seat_seed(cohort, seat, &randomness.value), &seated, proofs)
        .map_err(|_| Error::WrongDraw)?;
    let mut registration: Registration = store.get(&account)?;
    registration.bond = registration.bond.checked_sub(config.seat_bond).ok_or(Error::Bond)?;
    let next = Warden::new(account, registration.share_key, config.seat_bond, holder.runs);
    bond::place(store, &mut head, &account, &mut registration, place)?;
    store.put(&account, &registration)?;
    let until = holder.runs;
    let before = core::mem::replace(holder.warden_mut(seat)?, next);
    holder.former.push(Former { seat, warden: before, until });
    // It can fill no seat again, so it cannot let a warden go: it hands its secrets over instead.
    if holder.former.len() >= MAX_FORMER {
        holder.close();
    }
    store.put(&cohort, &holder)?;
    store.put(&(), &Formation::None)?;
    store.put(&(), &head)?;
    Ok(account)
}

/// What cohort `number`'s draw goes by.
pub fn seed(number: u64, beacon: &[u8; 32]) -> [u8; 32] {
    hash("cohort-draw", &[&number.to_le_bytes(), beacon])
}

/// Anyone posts the draw, with the proofs that [`draw::prove`] gives for [`seed`]. Nothing about it is the poster's choice.
pub fn post_draw(store: &mut Store, now: u64, beacon: u64, proofs: &[Proof]) -> Result<u64, Error> {
    let mut head: Head = store.get(&())?;
    let config = head.config.clone();
    let Formation::Waiting { since, pool, seat: None } = store.get(&())? else { return Err(Error::WrongState) };
    if now >= since.saturating_add(config.draw_time) {
        return Err(Error::WrongState);
    }
    let randomness = first_beacon_after(store, &config, beacon, since)?;
    let cohort = head.cohorts;
    let drawn = draw::verify(&pool, &seed(cohort, &randomness.value), config.params.n(), proofs)
        .map_err(|_| Error::WrongDraw)?;
    let mut seats = Vec::with_capacity(drawn.len());
    for account in drawn {
        let mut registration: Registration = store.get(&account)?;
        // The pool had no warden without it, and nothing takes it before the draw is over: not `unbonding_time`, and no fine.
        registration.bond = registration.bond.checked_sub(config.seat_bond).ok_or(Error::Bond)?;
        store.put(&account, &registration)?;
        seats.push(Warden::new(account, registration.share_key, config.seat_bond, 0));
    }
    store.create(&cohort, &Cohort::new(seats, pool, since, beacon, now))?;
    store.put(&(), &Formation::Gathering { cohort })?;
    head.cohorts += 1;
    store.put(&(), &head)?;
    Ok(cohort)
}

/// A warden drawn is here. One that was away then, or replaces another, can say so later.
pub fn ready(store: &mut Store, caller: Caller, now: u64, cohort: u64, chat: [u8; 32]) -> Result<(), Error> {
    let config = store.get::<Head>(&())?.config;
    let record: Cohort = store.get(&cohort)?;
    let by = caller.account()?;
    let seat = record.seat(&by)?;
    match record.phase {
        Phase::Gathering { since } if now >= since.saturating_add(config.ready_time) => return Err(Error::WrongState),
        Phase::Void => return Err(Error::WrongState),
        _ => {}
    }
    if store.find::<Ready>(&(cohort, seat))?.is_some_and(|ready| ready.by == by) {
        return Err(Error::Exists);
    }
    store.put(&(cohort, seat), &Ready { by, at: now, chat })
}

/// What closing a formation makes of a warden, and the fine it pays.
fn settle(config: &Config, registration: &mut Registration, here: bool, formed: bool) -> u128 {
    if !formed {
        registration.bond = registration.bond.saturating_add(config.seat_bond);
    }
    if here {
        0
    } else {
        registration.leave(config)
    }
}

/// Anyone closes the formation once every warden is here or the time to say so is over. Returns whether the cohort
/// formed. `proofs` has one for each seat, from [`proofs`].
pub fn form(store: &mut Store, now: u64, proofs: &[Proof]) -> Result<bool, Error> {
    let mut head: Head = store.get(&())?;
    let config = head.config.clone();
    let Formation::Gathering { cohort } = store.get(&())? else { return Err(Error::WrongState) };
    let mut record: Cohort = store.get(&cohort)?;
    let Phase::Gathering { since } = record.phase else { return Err(Error::Corrupt) };
    let here = config
        .params
        .seats()
        .map(|seat| Ok(store.find::<Ready>(&(cohort, seat))?.is_some()))
        .collect::<Result<Vec<_>, Error>>()?;
    let count = here.iter().filter(|here| **here).count();
    if count < here.len() && now < since.saturating_add(config.ready_time) {
        return Err(Error::WrongState);
    }
    if proofs.len() != here.len() {
        return Err(Error::Invalid);
    }
    let formed = count >= config.ready_quorum.into();
    for ((warden, here), proof) in record.seats.iter_mut().zip(here).zip(proofs) {
        let mut registration: Registration = store.get(&warden.account)?;
        let fine = settle(&config, &mut registration, here, formed);
        head.keep(fine);
        if !formed {
            warden.bond = 0;
        }
        bond::place(store, &mut head, &warden.account, &mut registration, proof)?;
        store.put(&warden.account, &registration)?;
    }
    if formed {
        let mut capacities: Capacities = store.get(&())?;
        capacities.0.push(Capacity { cohort, free: config.seat_bond });
        capacities.save(store, now)?;
        head.short = false;
    }
    record.made = now;
    record.phase = if formed { Phase::Open } else { Phase::Void };
    store.put(&cohort, &record)?;
    store.put(&(), &Formation::None)?;
    store.put(&(), &head)?;
    Ok(formed)
}

/// The proofs for [`form`], each for the pool as the ones before leave it. `wardens` are the cohort's, in seat order, with
/// whether each is here. `pool` is left as the formation leaves it.
pub fn proofs(
    config: &Config,
    pool: &mut Pool,
    wardens: &[(AccountId, Registration, bool)],
) -> Result<Vec<Proof>, Error> {
    let formed = wardens.iter().filter(|(.., here)| *here).count() >= config.ready_quorum.into();
    let prove = |(account, registration, here): &(AccountId, Registration, bool)| {
        let mut registration = *registration;
        settle(config, &mut registration, *here, formed);
        registration.proof(config, account, pool)
    };
    wardens.iter().map(prove).collect()
}

#[cfg(test)]
mod tests;
