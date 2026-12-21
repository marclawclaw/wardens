//! What becomes of a cohort when wardens leave it or are lost.
//!
//! While it is open, a seat whose warden is lost or wants to leave goes to a new warden, drawn from the pool: see
//! [`crate::formation::replace`]. The others then deal all its secrets anew, so that the new warden has shares and the old
//! one's are of no use: see [`crate::anchor::start_move`].
//!
//! A cohort that has closed cannot heal, as too few of its wardens are left to be sure, or one was at fault. It hands its
//! secrets over to an heir: a cohort drawn among those with room for all of them, as for a new secret. If there is none,
//! that calls for a new cohort.
//!
//! A bond is free once no secret depends on its warden any more, and some time has passed in which shares that got out can
//! still be shown: see [`leak`].
use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::{possession, Point, Schnorr, Seat, SecretId};

use crate::anchor::{active_anchor, Run};
use crate::bond::{self, Registration};
use crate::cohort::{Cohort, Former, Heir, Phase, Standing, Waiting, MAX_HEIRS};
use crate::formation::check_unfrozen;
use crate::hash::hash;
use crate::pool::Proof;
use crate::program::{draw_cohort, part, unlist, Caller, Config, Drawn, Error, Head, Secret, State};
use crate::release::{free, Event};
use crate::store::{Payment, Store};
use crate::transcript::{Bytes32, Layout, Leaf, Piece};
use crate::AccountId;

/// A warden asks for another to take its seat. Until that has happened it has the duties of the seat.
pub fn leave(store: &mut Store, caller: Caller, cohort: u64) -> Result<(), Error> {
    let mut record: Cohort = store.get(&cohort)?;
    let seat = record.seat(&caller.account()?)?;
    let warden = record.warden_mut(seat)?;
    if warden.leaving {
        return Err(Error::Exists);
    }
    warden.leaving = true;
    store.put(&cohort, &record)
}

/// Anyone has a closed cohort with active secrets wait for a beacon value that finds it an heir, if it has none that is
/// open, and no run of its own or move out of it is under way.
pub fn succeed(store: &mut Store, now: u64, cohort: u64) -> Result<(), Error> {
    let mut record: Cohort = store.get(&cohort)?;
    let holds = record.batches.iter().any(|batch| batch.secrets > 0);
    // A run that is under way could still add secrets, or move them to the last heir.
    let full = record.heirs.len() >= MAX_HEIRS;
    if record.phase != Phase::Closed || !holds || record.busy || record.waiting.is_some() || full {
        return Err(Error::WrongState);
    }
    if let Some(heir) = record.heirs.last() {
        if store.get::<Cohort>(&heir.cohort)?.phase != Phase::Closed {
            return Err(Error::WrongState);
        }
    }
    let capacities = unlist(store, now, cohort)?;
    record.waiting = Some(Waiting { since: now, capacities });
    store.put(&cohort, &record)
}

/// What a closed cohort's heir is drawn by, in place of a secret's id.
pub fn estate(cohort: u64) -> Bytes32 {
    hash("estate", &[&cohort.to_le_bytes()])
}

/// Anyone finds the heir, with the first beacon value that counts. It sets aside what the cohort's active secrets reserve
/// of each seat's bond. If no cohort has room, the closed one waits as if from now, and the result is `None`.
pub fn find_heir(store: &mut Store, now: u64, cohort: u64, beacon: u64) -> Result<Option<u64>, Error> {
    let mut record: Cohort = store.get(&cohort)?;
    let Waiting { since, capacities } = record.waiting.ok_or(Error::WrongState)?;
    let drawn = Drawn { since, capacities, beacon };
    let (heir, current) = draw_cohort(store, now, &estate(cohort), &drawn, record.held)?;
    record.waiting = match heir {
        Some(heir) => {
            record.heirs.push(Heir { cohort: heir, drawn });
            None
        }
        None => Some(Waiting { since: now, capacities: current.digest() }),
    };
    store.put(&cohort, &record)?;
    Ok(heir)
}

/// A warden takes back the bond of a seat that no secret depends on any more: of one that went to another, once the cohort
/// has no batch from before, or of a closed cohort that has none at all. It asks twice, first to have the time counted.
/// `proof` is for its place in the pool.
pub fn take_bond(
    store: &mut Store,
    caller: Caller,
    now: u64,
    cohort: u64,
    seat: Seat,
    proof: &Proof,
) -> Result<(), Error> {
    let account = caller.account()?;
    let mut record: Cohort = store.get(&cohort)?;
    let batches = record.batches.clone();
    let empty = record.phase == Phase::Closed && !record.busy && batches.is_empty();
    let current = record.warden(seat)?.account == account;
    // It may have left the same seat twice.
    let own = |former: &&mut Former| {
        let warden = &former.warden;
        former.seat == seat && warden.account == account && warden.bond > 0 && warden.standing != Standing::Excluded
    };
    let former = record.former.iter_mut().find(own);
    let (warden, unneeded) = match former {
        Some(former) => {
            let until = former.until;
            (&mut former.warden, batches.iter().all(|batch| batch.run >= until))
        }
        None if current => (record.warden_mut(seat)?, empty),
        None => return Err(Error::Forbidden),
    };
    if !unneeded || warden.standing == Standing::Excluded || warden.bond == 0 {
        return Err(Error::WrongState);
    }
    let mut head: Head = store.get(&())?;
    match warden.free {
        None => warden.free = Some(now),
        Some(free) if now < free.saturating_add(head.config.unbonding_time) => return Err(Error::WrongState),
        Some(_) => {
            check_unfrozen(store, &head.config, now)?;
            let mut registration: Registration = store.get(&account)?;
            registration.bond =
                registration.bond.checked_add(core::mem::take(&mut warden.bond)).ok_or(Error::Corrupt)?;
            bond::place(store, &mut head, &account, &mut registration, proof)?;
            store.put(&account, &registration)?;
            store.put(&(), &head)?;
        }
    }
    store.put(&cohort, &record)
}

/// What whoever has a secret proves possession under, to show that it got out. It names who proves it, so that nobody
/// else can use it.
pub fn misuse_question(config: &Config, id: &SecretId, by: &AccountId) -> [u8; 32] {
    hash("misuse", &[&config.program, id, by])
}

/// Anyone who has a secret that was never released shows it, with a proof from [`possession::prove`] for
/// [`misuse_question`]: at least `t` wardens of its cohort put it together, or let it out. Which ones nobody can tell, so
/// every seat that had its shares pays what the secret reserves of its bond. [`Config::leak_reward`] percent of that
/// goes to the caller, so that a warden has reason to give away those it put the secret together with, and the rest to
/// whoever paid for the secret. The cohort closes, and the secret is over.
///
/// The cohort that holds the secret pays, though `t` wardens of one that held it before could have put it together too.
pub fn report_misuse(store: &mut Store, caller: Caller, now: u64, id: &SecretId, proof: &Schnorr) -> Result<(), Error> {
    let by = caller.account()?;
    let mut head: Head = store.get(&())?;
    let mut secret: Secret = store.get(id)?;
    let State::Active { cohort, run, item, key } = secret.state else { return Err(Error::WrongState) };
    if let Some(last) = secret.last {
        if store.get::<Event>(&last)?.action.releases() {
            return Err(Error::WrongState);
        }
    }
    let public = Point::from_vetted(key).ok_or(Error::Corrupt)?;
    if !possession::verify(&misuse_question(&head.config, id, &by), &[(*id, public)], proof) {
        return Err(Error::Invalid);
    }
    let mut record: Cohort = store.get(&cohort)?;
    let taken = record.charge(run, secret.reservation)?;
    record.close();
    secret.state = State::Over { cohort, run, item, key };
    free(store, now, &mut head, &mut record, cohort, run, &secret)?;
    store.put(&cohort, &record)?;
    store.put(id, &secret)?;
    let reward = part(taken, head.config.leak_reward);
    store.pay(Payment::Out { to: by, amount: reward });
    store.pay(Payment::Out { to: secret.payer, amount: taken - reward });
    store.put(&(), &head)
}

/// A share that got out: whose it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Leaked {
    pub cohort: u64,
    pub run: u64,
    /// The secret's position in the run.
    pub item: u16,
    pub seat: Seat,
}

/// What whoever has a warden's share proves possession under. It names who proves it, so that nobody else can use it.
pub fn leak_question(config: &Config, leaked: &Leaked, by: &AccountId) -> [u8; 32] {
    let leaked = borsh::to_vec(leaked).expect("writing to memory");
    hash("leak", &[&config.program, &leaked, by])
}

/// Anyone who has a warden's share of a secret shows it, with a proof from [`possession::prove`] for [`leak_question`]. The
/// warden loses its whole bond, of which [`Config::leak_reward`] percent go to the caller. If it still has the seat, the
/// cohort closes, and its secrets go to an heir. `share` is the public share, a piece of the run's transcript.
///
/// Once a secret is to be released its recipient has shares of it, so they show nothing.
pub fn leak(store: &mut Store, caller: Caller, leaked: &Leaked, share: &Piece, proof: &Schnorr) -> Result<(), Error> {
    let by = caller.account()?;
    let mut head: Head = store.get(&())?;
    let Leaked { cohort, run, item, seat } = *leaked;
    let id: SecretId = *store.get::<Run>(&(cohort, run))?.secrets.get(usize::from(item)).ok_or(Error::Invalid)?;
    let secret: Secret = store.get(&id)?;
    let released = match secret.last {
        Some(last) => store.get::<Event>(&last)?.action.releases(),
        None => false,
    };
    if released || !matches!(secret.state, State::Active { .. }) {
        return Err(Error::WrongState);
    }
    let anchor = active_anchor(store, cohort, run)?;
    if !Layout::new(&anchor, head.config.params).holds(&anchor, Leaf::Share(item, seat), share) {
        return Err(Error::Invalid);
    }
    let public = share.contents[..].try_into().ok().and_then(Point::from_vetted).ok_or(Error::Corrupt)?;
    if !possession::verify(&leak_question(&head.config, leaked, &by), &[(id, public)], proof) {
        return Err(Error::Invalid);
    }
    let mut record: Cohort = store.get(&cohort)?;
    if record.holder(seat, run)?.bond == 0 {
        return Err(Error::WrongState);
    }
    let taken = record.exclude(seat, run, 0)?;
    store.put(&cohort, &record)?;
    let reward = part(taken, head.config.leak_reward);
    store.pay(Payment::Out { to: by, amount: reward });
    head.keep(taken - reward);
    store.put(&(), &head)
}

#[cfg(test)]
mod tests;
