//! Using a secret: an event that the secret's policy allows makes its cohort release it, or compute a value from it.
//!
//! Only the program that the policy names can raise an event, and the event fixes what the cohort's wardens do: whom they
//! encrypt their shares to, or which point they multiply by them. Each posts its part here. A part of a derived value is
//! checked when it is posted. Whether a share is right, only its recipient can tell, and it has a time to show one that
//! is not.
use alloc::collections::BTreeMap;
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
use crate::AccountId;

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
    /// Who paid for the parts, and gets back what nobody earned.
    pub payer: AccountId,
    /// When a warden that gave nothing is late. See [`deadline`].
    pub due: u64,
    /// The seats whose parts count, once there are `t`. None do if the secret was retired first.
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
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Gift<G = Given> {
    pub at: u64,
    /// When the recipient showed that it is not the seat's share.
    pub bad: Option<u64>,
    /// Comes last, see [`Unread`].
    pub given: G,
}

/// What was given, as bytes. Reading a point costs the program a million cycles, and it has no need to know the parts
/// of all seats to count them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unread(Vec<u8>);

impl BorshSerialize for Unread {
    fn serialize<W: borsh::io::Write>(&self, writer: &mut W) -> borsh::io::Result<()> {
        writer.write_all(&self.0)
    }
}

impl BorshDeserialize for Unread {
    fn deserialize_reader<R: borsh::io::Read>(reader: &mut R) -> borsh::io::Result<Self> {
        let (mut rest, mut some) = (Vec::new(), [0; 256]);
        loop {
            match reader.read(&mut some)? {
                0 => return Ok(Self(rest)),
                count => rest.extend_from_slice(&some[..count]),
            }
        }
    }
}

impl<G: BorshSerialize + BorshDeserialize> Record for Gift<G> {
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
///
/// `payer` pays [`Config::event_fee`] for every seat, which goes to the wardens that give their parts. Each event also
/// gives the cohort [`Config::event_time`] more for those after it. So nobody can raise so many that honest wardens are
/// late with some, and none has to wait until others are over.
#[allow(clippy::too_many_arguments)]
pub fn raise(
    store: &mut Store,
    caller: Caller,
    now: u64,
    id: &SecretId,
    kind: u8,
    point: Option<Bytes32>,
    payer: AccountId,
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
    let mut holder: Cohort = store.get(&cohort)?;
    let due = if retires {
        now
    } else {
        store.pay(Payment::In { from: payer, amount: fees(&head.config, 0)? });
        holder.due = holder.due.max(now).saturating_add(head.config.event_time);
        let batch = holder.batch(run)?;
        batch.events = batch.events.checked_add(1).ok_or(Error::TooMuch)?;
        holder.due.saturating_add(head.config.release_time)
    };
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
        payer,
        due,
        done: retires.then(Vec::new),
    };
    store.create(&number, &event)?;
    secret.last = Some(number);
    if retires {
        secret.state = State::Over { cohort, run, item, key };
        free(store, now, &mut head, &mut holder, cohort, run, &secret)?;
    }
    store.put(&cohort, &holder)?;
    store.put(id, &secret)?;
    store.put(&(), &head)?;
    Ok(number)
}

/// What the seats that have yet to give their parts could earn, of an event that `given` gave theirs for.
fn fees(config: &Config, given: usize) -> Result<u128, Error> {
    let left = config.params.n().saturating_sub(given);
    config.event_fee.checked_mul(left as u128).ok_or(Error::TooMuch)
}

/// When a warden that gave nothing for an event is late. After a share is shown wrong, the others have the whole time
/// again: they could not know that theirs is needed.
pub fn deadline<'a, G: 'a>(config: &Config, event: &Event, gifts: impl Iterator<Item = &'a Gift<G>>) -> u64 {
    let again = gifts.filter_map(|gift| gift.bad).max().map_or(0, |at| at.saturating_add(config.release_time));
    event.due.max(again)
}

/// `holder`, which is `cohort`, holds the secret no more. The caller stores `head` and `holder`.
fn free(
    store: &mut Store,
    now: u64,
    head: &mut Head,
    holder: &mut Cohort,
    cohort: u64,
    run: u64,
    secret: &Secret,
) -> Result<(), Error> {
    head.keep(holder.uncover(secret.reservation)?);
    let batch = holder.batch(run)?;
    batch.secrets = batch.secrets.checked_sub(1).ok_or(Error::Corrupt)?;
    holder.tidy();
    // Once the cohort is closed, it is its heir that has room set aside.
    let room = if holder.phase == Phase::Open { Some(cohort) } else { holder.heirs.last().map(|heir| heir.cohort) };
    let Some(room) = room else { return Ok(()) };
    let mut capacities: Capacities = store.get(&())?;
    if let Some(own) = capacities.0.iter_mut().find(|capacity| capacity.cohort == room) {
        own.free = own.free.checked_add(secret.reservation).ok_or(Error::Corrupt)?;
        capacities.save(store, now)?;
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

/// Whether the event's secret is nobody's duty any more.
fn is_over(store: &Store, event: &Event) -> Result<bool, Error> {
    Ok(matches!(store.get::<Secret>(&event.secret)?.state, State::Over { .. }))
}

/// A warden gives its part, and gets the fee for it. `share` is its `Y_i`, which a part of a derived value is checked against.
///
/// A warden that lost its seat, or has left it, can still do so: the secret may depend on it. One that was at fault cannot.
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
    if record.done.is_some() || is_over(store, &record)? {
        return Err(Error::WrongState);
    }
    let seat = given.seat();
    let warden = *store.get::<Cohort>(&record.cohort)?.holder(seat, record.run)?;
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
    store.create(&(event, seat), &Gift { given: *given, at: now, bad: None })?;
    store.pay(Payment::Out { to: account, amount: config.event_fee });
    Ok(())
}

/// The recipient shows that a share is wrong. Its warden loses its seat's bond, but for what covers other secrets. That
/// follows as they are released.
///
/// This makes the scalar that the warden sent public, so the recipient should only do it for one that is wrong.
pub fn complain(
    store: &mut Store,
    caller: Caller,
    now: u64,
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
    if record.done.is_some() || gift.bad.is_some() {
        return Err(Error::WrongState);
    }
    let public = share_key(store, &head.config, &record, seat, share)?;
    let recipient = Point::from_vetted(record.point).ok_or(Error::Corrupt)?;
    let scope = scope(&head.config, event, &record);
    match release::judge_share(&scope, &record.secret, &recipient, &given, &public, opening) {
        Ok(Verdict::Upheld(_)) => {}
        _ => return Err(Error::Unfounded),
    }
    gift.bad = Some(now);
    store.put(&(event, seat), &gift)?;
    let mut holder: Cohort = store.get(&record.cohort)?;
    let secret: Secret = store.get(&record.secret)?;
    // It may have moved on since.
    let here = matches!(secret.state, State::Active { cohort, .. } if cohort == record.cohort);
    let own = if here { secret.reservation } else { 0 };
    let others = holder.held.checked_sub(own).ok_or(Error::Corrupt)?;
    let taken = holder.exclude(seat, record.run, others)?;
    store.put(&record.cohort, &holder)?;
    let reward = part(taken, head.config.reward);
    store.pay(Payment::Out { to, amount: reward });
    head.keep(taken - reward);
    store.put(&(), &head)
}

/// Anyone closes an event that has its `t` parts, once the time to show a wrong share is over. After a release the secret
/// is the recipient's, and needs no cover any more. Where the secret was retired before its event had its parts, `seats`
/// is empty. What nobody earned of the fees goes back.
pub fn complete(store: &mut Store, now: u64, event: u64, seats: &[Seat]) -> Result<(), Error> {
    let mut head: Head = store.get(&())?;
    let config = head.config.clone();
    let mut record: Event = store.get(&event)?;
    if record.done.is_some() {
        return Err(Error::WrongState);
    }
    let dropped = seats.is_empty() && is_over(store, &record)?;
    if !dropped && (seats.len() != config.params.t() || !seats.windows(2).all(|pair| pair[0] < pair[1])) {
        return Err(Error::Invalid);
    }
    let releases = record.action.releases();
    for &seat in seats {
        let gift: Gift<Unread> = store.get(&(event, seat))?;
        if gift.bad.is_some() || releases && now < gift.at.saturating_add(config.challenge_time) {
            return Err(Error::WrongState);
        }
    }
    let kept = head.kept;
    if releases {
        let mut secret: Secret = store.get(&record.secret)?;
        let State::Active { cohort, run, item, key } = secret.state else { return Err(Error::Corrupt) };
        secret.state = State::Over { cohort, run, item, key };
        let mut holder: Cohort = store.get(&cohort)?;
        free(store, now, &mut head, &mut holder, cohort, run, &secret)?;
        store.put(&cohort, &holder)?;
        store.put(&record.secret, &secret)?;
    }
    let mut holder: Cohort = store.get(&record.cohort)?;
    let batch = holder.batch(record.run)?;
    batch.events = batch.events.checked_sub(1).ok_or(Error::Corrupt)?;
    holder.tidy();
    store.put(&record.cohort, &holder)?;
    // Only then, so as not to get in the way of everything else.
    if head.kept != kept {
        store.put(&(), &head)?;
    }
    let gifts = gifts(store, &config, event)?.len();
    store.pay(Payment::Out { to: record.payer, amount: fees(&config, gifts)? });
    record.done = Some(seats.to_vec());
    store.put(&event, &record)
}

fn gifts(store: &Store, config: &Config, event: u64) -> Result<BTreeMap<Seat, Gift<Unread>>, Error> {
    let gift = |seat| store.find(&(event, seat)).map(|gift| gift.map(|gift| (seat, gift))).transpose();
    config.params.seats().filter_map(gift).collect()
}

/// Anyone takes the seat of a warden that gave nothing in time, if too few others did. `proof` is for its place in the
/// pool.
pub fn miss(store: &mut Store, caller: Caller, now: u64, event: u64, seat: Seat, proof: &Proof) -> Result<(), Error> {
    let to = caller.account()?;
    let config = store.get::<Head>(&())?.config;
    let record: Event = store.get(&event)?;
    if record.done.is_some() || is_over(store, &record)? {
        return Err(Error::WrongState);
    }
    let gifts = gifts(store, &config, event)?;
    let good = gifts.values().filter(|gift| gift.bad.is_none()).count();
    if gifts.contains_key(&seat) || now < deadline(&config, &record, gifts.values()) {
        return Err(Error::WrongState);
    }
    // Whoever has left the seat, or come after, owes nothing.
    let holder: Cohort = store.get(&record.cohort)?;
    let warden = holder.warden(seat)?;
    if good >= config.params.t() || warden.standing != Standing::Seated || warden.from > record.run {
        return Err(Error::WrongState);
    }
    let reward = summons::take_seat(store, now, record.cohort, seat, proof)?;
    store.pay(Payment::Out { to, amount: reward });
    Ok(())
}

#[cfg(test)]
mod tests;
