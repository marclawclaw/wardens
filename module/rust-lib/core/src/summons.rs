//! Calling on a warden to show, on LEZ, that it is here and still holds its shares.
//!
//! Wardens check in with each other in their cohort's chat, so LEZ hears nothing while all is well. When one goes silent,
//! or when someone who cannot see the chat wants to know, anyone may summon it here, for a fee. If it answers in time the
//! fee is its own. If not, its seat is lost, and the fee goes back with part of the fine. So nobody can take a seat from
//! a warden that answers, however many want to.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::{possession, Point, Schnorr, Seat, SecretId};

use crate::anchor::{Run, Stage};
use crate::bond::{self, Registration};
use crate::cohort::{Cohort, Phase, Standing};
use crate::formation::{check_unfrozen, Formation};
use crate::hash::hash;
use crate::pool::Proof;
use crate::program::{part, Caller, Config, Error, Head, Secret, State};
use crate::store::{key, Key, Payment, Record, Store};
use crate::transcript::{Layout, Leaf, Piece};
use crate::AccountId;

/// Secrets that one summons may ask about.
pub const MAX_ASKED: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Summons {
    pub since: u64,
    /// Whose seat it was. Whoever comes after does not have to answer.
    pub warden: AccountId,
    pub secrets: Vec<SecretId>,
    pub over: bool,
}

impl Record for Summons {
    const TAG: u8 = 13;
    type Id = SummonsId;
}

/// Each summoner has its own, so that nobody can be in the way by summoning first and waiting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct SummonsId {
    pub cohort: u64,
    pub seat: Seat,
    pub by: AccountId,
}

/// Who summoned a seat and has no answer yet, as a [`List`](crate::store::List): where a warden learns of its summonses.
pub fn inbox(cohort: u64, seat: Seat) -> Key {
    key::<Inbox>(&(cohort, seat))
}

#[derive(BorshSerialize, BorshDeserialize)]
struct Inbox;

impl Record for Inbox {
    const TAG: u8 = 17;
    type Id = (u64, Seat);
}

/// What an answer to a summons proves possession under.
pub fn question(config: &Config, id: &SummonsId, since: u64) -> [u8; 32] {
    let id = borsh::to_vec(id).expect("writing to memory");
    hash("summons", &[&config.program, &id, &since.to_le_bytes()])
}

/// Anyone summons a seat, to show its shares of `secrets`, or just that it is here if there are none.
pub fn summon(
    store: &mut Store,
    caller: Caller,
    now: u64,
    cohort: u64,
    seat: Seat,
    secrets: &[SecretId],
) -> Result<(), Error> {
    let by = caller.account()?;
    let config = store.get::<Head>(&())?.config;
    let record: Cohort = store.get(&cohort)?;
    let warden = *record.warden(seat)?;
    if !matches!(record.phase, Phase::Open | Phase::Closed) || warden.standing != Standing::Seated {
        return Err(Error::WrongState);
    }
    let repeated = secrets.iter().enumerate().any(|(i, secret)| secrets[..i].contains(secret));
    if secrets.len() > MAX_ASKED || repeated {
        return Err(Error::Invalid);
    }
    for id in secrets {
        // One that came later has no shares of a batch before.
        let held = |state| matches!(state, State::Active { cohort: holder, run, .. } if holder == cohort && run >= warden.from);
        if !held(store.get::<Secret>(id)?.state) {
            return Err(Error::WrongState);
        }
    }
    let id = SummonsId { cohort, seat, by };
    if store.find::<Summons>(&id)?.is_some_and(|summons| !summons.over) {
        return Err(Error::Exists);
    }
    store.put(&id, &Summons { since: now, warden: warden.account, secrets: secrets.to_vec(), over: false })?;
    store.list(inbox(cohort, seat), by, true);
    store.pay(Payment::In { from: by, amount: config.summons_fee });
    Ok(())
}

/// The seat's public shares of the secrets asked about that the cohort still holds, in order, and one proof for all of them, from [`possession::prove`] for [`question`].
#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Answer {
    pub shares: Vec<Piece>,
    pub proof: Schnorr,
}

/// The warden answers. `answer` is needed only if the summons asks about secrets.
pub fn answer(
    store: &mut Store,
    caller: Caller,
    now: u64,
    id: &SummonsId,
    answer: Option<&Answer>,
) -> Result<(), Error> {
    let account = caller.account()?;
    let config = store.get::<Head>(&())?.config;
    if store.get::<Cohort>(&id.cohort)?.seat(&account)? != id.seat {
        return Err(Error::Forbidden);
    }
    let mut summons: Summons = store.get(id)?;
    if summons.over || summons.warden != account || now >= summons.since.saturating_add(config.answer_time) {
        return Err(Error::WrongState);
    }
    // A secret may have left the cohort since the summons, and its shares with it.
    let mut held = Vec::with_capacity(summons.secrets.len());
    for secret in &summons.secrets {
        match store.get::<Secret>(secret)?.state {
            State::Active { cohort, run, item, .. } if cohort == id.cohort => held.push((secret, run, item)),
            _ => {}
        }
    }
    if !held.is_empty() {
        let answer = answer.filter(|answer| answer.shares.len() == held.len()).ok_or(Error::Invalid)?;
        let mut publics = Vec::with_capacity(held.len());
        for ((secret, run, item), piece) in held.into_iter().zip(&answer.shares) {
            let Stage::Active { anchor } = store.get::<Run>(&(id.cohort, run))?.stage else {
                return Err(Error::Corrupt);
            };
            if !Layout::new(&anchor, config.params).holds(&anchor, Leaf::Share(item, id.seat), piece) {
                return Err(Error::Invalid);
            }
            let share = piece.contents[..].try_into().ok().and_then(Point::from_vetted).ok_or(Error::Corrupt)?;
            publics.push((*secret, share));
        }
        if !possession::verify(&question(&config, id, summons.since), &publics, &answer.proof) {
            return Err(Error::Invalid);
        }
    }
    summons.over = true;
    store.put(id, &summons)?;
    store.list(inbox(id.cohort, id.seat), id.by, false);
    store.pay(Payment::Out { to: account, amount: config.summons_fee });
    Ok(())
}

/// Anyone closes a summons that the warden did not answer in time. Its seat is lost. `proof` is for its place in the pool,
/// which it leaves. There is no hurry, so this waits while registrations may not change.
pub fn lose_seat(store: &mut Store, now: u64, id: &SummonsId, proof: &Proof) -> Result<(), Error> {
    let config = store.get::<Head>(&())?.config;
    let mut summons: Summons = store.get(id)?;
    let warden = *store.get::<Cohort>(&id.cohort)?.warden(id.seat)?;
    let its = warden.account == summons.warden;
    if summons.over || its && now < summons.since.saturating_add(config.answer_time) {
        return Err(Error::WrongState);
    }
    summons.over = true;
    store.put(id, &summons)?;
    store.list(inbox(id.cohort, id.seat), id.by, false);
    // Another summons, a fault, or another warden may have come first. Then the fee goes back and that is all.
    let reward =
        if its && warden.standing == Standing::Seated { take_seat(store, now, id.cohort, id.seat, proof)? } else { 0 };
    store.pay(Payment::Out { to: id.by, amount: config.summons_fee.saturating_add(reward) });
    Ok(())
}

/// Takes a seat from a warden that did not do its duty, and a fine. Returns the part of it that is for whoever showed that.
pub(crate) fn take_seat(store: &mut Store, now: u64, cohort: u64, seat: Seat, proof: &Proof) -> Result<u128, Error> {
    let mut head: Head = store.get(&())?;
    let config = head.config.clone();
    let mut record: Cohort = store.get(&cohort)?;
    let account = record.warden(seat)?.account;
    record.lose(seat, &config)?;
    store.put(&cohort, &record)?;
    let mut registration: Registration = store.get(&account)?;
    check_unfrozen(store, &config, now)?;
    let fine = match store.get(&())? {
        Formation::Waiting { .. } => registration.leave_before_draw(&config),
        _ => registration.leave(&config),
    };
    bond::place(store, &mut head, &account, &mut registration, proof)?;
    store.put(&account, &registration)?;
    let reward = part(fine, config.reward);
    head.keep(fine - reward);
    store.put(&(), &head)?;
    Ok(reward)
}

#[cfg(test)]
mod tests;
