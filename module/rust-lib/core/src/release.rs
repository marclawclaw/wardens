//! Using a secret: an event that the secret's policy allows makes its cohort release it, or compute a value from it.
//!
//! Only the program that the policy names can raise an event, and the event fixes what the cohort's wardens do: whom they
//! encrypt their shares to, or which point they multiply by them. Each posts its part here. A part of a derived value is
//! checked when it is posted. Whether a share is right, only its recipient can tell, and it has a time to show one that
//! is not.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::derive::{self, Part};
use wardens_threshold::release::{self, Contribution};
use wardens_threshold::{Opening, Operation, Point, Scope, Seat, SecretId, Verdict};

use crate::anchor::{Run, Stage};
use crate::cohort::{Cohort, Phase, Standing};
use crate::hash::hash;
use crate::pool::Proof;
use crate::program::{part, Action, Caller, Capacities, Config, Error, Extension, Head, Secret, State};
use crate::store::{Payment, Record, Store};
use crate::summons;
use crate::transcript::{Bytes32, Layout, Leaf, Piece};

/// Something that the policy of a secret allows, raised by whom it names. By its number, which counts all events.
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Event {
    pub secret: SecretId,
    /// Which of the extension's event types, by position.
    pub kind: u8,
    pub action: Action,
    /// The recipient of a release, or the point `H` of a derivation. A point of the prime-order subgroup, or zeros if the
    /// secret is only to be deleted.
    pub point: Bytes32,
    pub since: u64,
    /// The secret's event before this one.
    pub previous: Option<u64>,
    /// Where the secret's shares are: its cohort, run and position.
    pub cohort: u64,
    pub run: u64,
    pub item: u16,
    /// The seats whose parts count, once there are `t`.
    pub done: Option<Vec<Seat>>,
}

impl Record for Event {
    const TAG: u8 = 18;
    type Id = u64;
}

/// A seat's part in an event.
#[allow(clippy::large_enum_variant)] // Kept one at a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Given {
    /// Its share, encrypted to the recipient.
    Share(Contribution),
    /// `s_i·H`.
    Part(Part),
}

impl Given {
    pub fn seat(&self) -> Seat {
        match self {
            Self::Share(share) => share.seat,
            Self::Part(part) => part.seat,
        }
    }
}

/// What a seat gave for an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Gift {
    pub given: Given,
    pub at: u64,
    /// The recipient showed that it is not the seat's share.
    pub bad: bool,
}

impl Record for Gift {
    const TAG: u8 = 19;
    type Id = (u64, Seat);
}

/// What an event's messages are bound to. Every event has its own.
pub fn scope(config: &Config, event: u64, record: &Event) -> Scope {
    let cohort = hash("cohort", &[&config.program, &record.cohort.to_le_bytes()]);
    let operation = if record.action == Action::Derive { Operation::Derive } else { Operation::Release };
    Scope { operation, cohort, run: event }
}

/// The program that the secret's policy names raises an event. `point` is a point that the event type leaves to it, as
/// [`Point::eighth`] gives it.
pub fn raise(
    store: &mut Store,
    caller: Caller,
    now: u64,
    id: &SecretId,
    kind: u8,
    point: Option<Bytes32>,
) -> Result<u64, Error> {
    let mut head: Head = store.get(&())?;
    let mut secret: Secret = store.get(id)?;
    let extension: Extension = store.get(&secret.extension)?;
    let declared = extension.events.get(usize::from(kind)).filter(|_| secret.events.contains(&kind));
    let declared = *declared.ok_or(Error::Forbidden)?;
    if declared.raiser != caller {
        return Err(Error::Forbidden);
    }
    let State::Active { cohort, run, item, key } = secret.state else { return Err(Error::WrongState) };
    // Once it is being released, nothing else happens to it.
    if let Some(last) = secret.last {
        let last: Event = store.get(&last)?;
        if last.action.releases() {
            return Err(Error::WrongState);
        }
    }
    let point = match (declared.action, point) {
        (Action::Release, None) => secret.recipient,
        (Action::ReleaseToNamed | Action::Derive, Some(point)) => {
            let point = Point::from_eighth(point).filter(|point| !point.is_identity()).ok_or(Error::Invalid)?;
            *point.as_bytes()
        }
        (Action::Retire, None) => [0; 32],
        _ => return Err(Error::Invalid),
    };
    let number = head.events;
    head.events += 1;
    let retires = declared.action == Action::Retire;
    let event = Event {
        secret: *id,
        kind,
        action: declared.action,
        point,
        since: now,
        previous: secret.last,
        cohort,
        run,
        item,
        done: retires.then(Vec::new),
    };
    store.create(&number, &event)?;
    secret.last = Some(number);
    if retires {
        secret.state = State::Over { cohort, run, item, key };
        free(store, cohort, &secret)?;
    }
    store.put(id, &secret)?;
    store.put(&(), &head)?;
    Ok(number)
}

/// The secret needs no cover any more.
fn free(store: &mut Store, cohort: u64, secret: &Secret) -> Result<(), Error> {
    let mut holder: Cohort = store.get(&cohort)?;
    holder.held = holder.held.checked_sub(secret.reservation).ok_or(Error::Corrupt)?;
    store.put(&cohort, &holder)?;
    if holder.phase != Phase::Open {
        return Ok(());
    }
    let mut capacities: Capacities = store.get(&())?;
    if let Some(own) = capacities.0.iter_mut().find(|capacity| capacity.cohort == cohort) {
        own.free = own.free.checked_add(secret.reservation).ok_or(Error::Corrupt)?;
        store.put(&(), &capacities)?;
    }
    Ok(())
}

/// `Y_i` of the event's secret, from a piece of the transcript.
fn share_key(store: &Store, config: &Config, event: &Event, seat: Seat, piece: &Piece) -> Result<Point, Error> {
    let Stage::Active { anchor } = store.get::<Run>(&(event.cohort, event.run))?.stage else {
        return Err(Error::Corrupt);
    };
    if !Layout::new(&anchor, config.params).holds(&anchor, Leaf::Share(event.item, seat), piece) {
        return Err(Error::Invalid);
    }
    piece.contents[..].try_into().ok().and_then(Point::from_vetted).ok_or(Error::Corrupt)
}

/// A warden gives its part. `share` is its `Y_i`, which a part of a derived value is checked against.
///
/// A warden that lost its seat can still do so: the secret may depend on it. One that was at fault cannot.
pub fn give(
    store: &mut Store,
    caller: Caller,
    now: u64,
    event: u64,
    given: &Given,
    share: Option<&Piece>,
) -> Result<(), Error> {
    let account = caller.account()?;
    let config = store.get::<Head>(&())?.config;
    let record: Event = store.get(&event)?;
    if record.done.is_some() {
        return Err(Error::WrongState);
    }
    let seat = given.seat();
    let warden = *store.get::<Cohort>(&record.cohort)?.warden(seat)?;
    if warden.account != account || warden.standing == Standing::Excluded {
        return Err(Error::Forbidden);
    }
    let scope = scope(&config, event, &record);
    let good = match (record.action, given, share) {
        (Action::Derive, Given::Part(part), Some(piece)) => {
            let public = share_key(store, &config, &record, seat, piece)?;
            let base = Point::from_vetted(record.point).ok_or(Error::Corrupt)?;
            derive::holds(&scope, &record.secret, &public, &base, part)
        }
        (Action::Release | Action::ReleaseToNamed, Given::Share(share), None) => {
            release::proven(&scope, &record.secret, share)
        }
        _ => false,
    };
    if !good {
        return Err(Error::Invalid);
    }
    store.create(&(event, seat), &Gift { given: *given, at: now, bad: false })
}

/// The recipient shows that a share is wrong. Its warden loses its seat's bond, but for what covers other secrets.
///
/// This makes the scalar that the warden sent public, so the recipient should only do it for one that is wrong.
pub fn complain(
    store: &mut Store,
    caller: Caller,
    event: u64,
    seat: Seat,
    share: &Piece,
    opening: &Opening,
) -> Result<(), Error> {
    let to = caller.account()?;
    let mut head: Head = store.get(&())?;
    let record: Event = store.get(&event)?;
    let mut gift: Gift = store.get(&(event, seat))?;
    let Given::Share(given) = gift.given else { return Err(Error::WrongState) };
    if record.done.is_some() || gift.bad {
        return Err(Error::WrongState);
    }
    let public = share_key(store, &head.config, &record, seat, share)?;
    let recipient = Point::from_vetted(record.point).ok_or(Error::Corrupt)?;
    let scope = scope(&head.config, event, &record);
    match release::judge_share(&scope, &record.secret, &recipient, &given, &public, opening) {
        Ok(Verdict::Upheld(_)) => {}
        _ => return Err(Error::Unfounded),
    }
    gift.bad = true;
    store.put(&(event, seat), &gift)?;
    let mut holder: Cohort = store.get(&record.cohort)?;
    let taken = holder.exclude(seat)?;
    store.put(&record.cohort, &holder)?;
    let reward = part(taken, head.config.reward);
    store.pay(Payment::Out { to, amount: reward });
    head.keep(taken - reward);
    store.put(&(), &head)
}

/// Anyone closes an event that has its `t` parts, once the time to show a wrong share is over. After a release the secret
/// is the recipient's, and needs no cover any more.
pub fn complete(store: &mut Store, now: u64, event: u64, seats: &[Seat]) -> Result<(), Error> {
    let config = store.get::<Head>(&())?.config;
    let mut record: Event = store.get(&event)?;
    if record.done.is_some() {
        return Err(Error::WrongState);
    }
    if seats.len() != config.params.t() || !seats.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(Error::Invalid);
    }
    let releases = record.action.releases();
    for &seat in seats {
        let gift: Gift = store.get(&(event, seat))?;
        if gift.bad || releases && now < gift.at.saturating_add(config.challenge_time) {
            return Err(Error::WrongState);
        }
    }
    if releases {
        let mut secret: Secret = store.get(&record.secret)?;
        let State::Active { cohort, run, item, key } = secret.state else { return Err(Error::Corrupt) };
        secret.state = State::Over { cohort, run, item, key };
        free(store, cohort, &secret)?;
        store.put(&record.secret, &secret)?;
    }
    record.done = Some(seats.to_vec());
    store.put(&event, &record)
}

/// Anyone takes the seat of a warden that gave nothing in time, if too few others did. `proof` is for its place in the
/// pool.
pub fn miss(store: &mut Store, caller: Caller, now: u64, event: u64, seat: Seat, proof: &Proof) -> Result<(), Error> {
    let to = caller.account()?;
    let config = store.get::<Head>(&())?.config;
    let record: Event = store.get(&event)?;
    if record.done.is_some() || now < record.since.saturating_add(config.release_time) {
        return Err(Error::WrongState);
    }
    let mut good = 0;
    for other in config.params.seats() {
        match store.find::<Gift>(&(event, other))? {
            Some(_) if other == seat => return Err(Error::WrongState),
            Some(gift) if !gift.bad => good += 1,
            _ => {}
        }
    }
    if good >= config.params.t() || store.get::<Cohort>(&record.cohort)?.warden(seat)?.standing != Standing::Seated {
        return Err(Error::WrongState);
    }
    let reward = summons::take_seat(store, now, record.cohort, seat, proof)?;
    store.pay(Payment::Out { to, amount: reward });
    Ok(())
}

#[cfg(test)]
mod tests;
