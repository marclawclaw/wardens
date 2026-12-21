//! Cohorts and their seats.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::Seat;

use crate::pool::Node;
use crate::program::{Config, Drawn, Error};
use crate::store::Record;
use crate::transcript::Bytes32;
use crate::AccountId;

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Warden {
    pub account: AccountId,
    /// Its share key, checked when it registered.
    pub share_key: Bytes32,
    /// What is left of [`Config::seat_bond`], which the seat took from the warden's bond.
    pub bond: u128,
    pub standing: Standing,
    /// A run it started came to nothing. It starts no other until the cohort has made secrets, so that it cannot keep the
    /// others from doing so.
    pub stalled: bool,
    /// The first run whose shares it has. Those of earlier ones are its predecessor's.
    pub from: u64,
    /// It asked to be replaced. Until it is, it has the duties of its seat.
    pub leaving: bool,
    /// Since when nothing needs its bond any more.
    pub free: Option<u64>,
}

impl Warden {
    pub fn new(account: AccountId, share_key: Bytes32, bond: u128, from: u64) -> Self {
        Self { account, share_key, bond, standing: Standing::Seated, stalled: false, from, leaving: false, free: None }
    }
}

/// A warden that another has replaced. Its bond stays until the cohort has no more secrets from its time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Former {
    pub seat: Seat,
    pub warden: Warden,
    /// The first run that it has no shares of.
    pub until: u64,
}

/// What a cohort still needs the shares of a run for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Batch {
    pub run: u64,
    /// Secrets that it holds with them.
    pub secrets: u16,
    /// Events that are not over, of secrets that it holds or has held with them.
    pub events: u32,
}

/// Batches a cohort may hold. More secrets wait until it has put some together, by a reshare to itself.
pub const MAX_BATCHES: usize = 64;
/// Seats a cohort may fill again. After that it can only hand over to another.
pub const MAX_FORMER: usize = 32;
/// Cohorts that may be found, one after another, to take over from one.
pub const MAX_HEIRS: usize = 16;

/// A cohort that takes over the secrets of a closed one, and how it was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Heir {
    pub cohort: u64,
    pub drawn: Drawn,
}

/// A closed cohort waits for a beacon value to find it an heir, by the capacities of `since`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Waiting {
    pub since: u64,
    pub capacities: Bytes32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Standing {
    Seated,
    /// It did not answer a summons.
    Lost,
    /// It was at fault, and lost its bond.
    Excluded,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Phase {
    /// Drawn. Its wardens say that they are here, from `since`.
    Gathering { since: u64 },
    /// It can take secrets.
    Open,
    /// It keeps the secrets it has and takes no more.
    Closed,
    /// Too few of its wardens were here. It never had a secret.
    Void,
}

#[derive(Clone, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub struct Cohort {
    /// In the order drawn. A seat goes to another warden only once its own is lost, or asks to leave.
    pub seats: Vec<Warden>,
    /// Those that others have replaced, in that order.
    pub former: Vec<Former>,
    /// By run.
    pub batches: Vec<Batch>,
    pub waiting: Option<Waiting>,
    /// The last one counts.
    pub heirs: Vec<Heir>,
    /// The pool it was drawn from, as it was when the draw was started, and the number of the beacon value that drew it.
    pub pool: Node,
    pub started: u64,
    pub beacon: u64,
    pub phase: Phase,
    /// What its active secrets reserve of each seat's bond.
    pub held: u128,
    /// Runs started. A run's number is in every message of it, so each attempt is a new run.
    pub runs: u64,
    /// The last run is not over.
    pub busy: bool,
    /// When it last made secrets, or formed.
    pub made: u64,
    /// When it should be through with the events raised so far.
    pub due: u64,
}

impl Record for Cohort {
    const TAG: u8 = 5;
    type Id = u64;
}

impl Cohort {
    /// Drawn from `pool`, by beacon value `beacon`.
    pub fn new(seats: Vec<Warden>, pool: Node, started: u64, beacon: u64, now: u64) -> Self {
        Self {
            seats,
            former: Vec::new(),
            batches: Vec::new(),
            waiting: None,
            heirs: Vec::new(),
            pool,
            started,
            beacon,
            phase: Phase::Gathering { since: now },
            held: 0,
            runs: 0,
            busy: false,
            made: now,
            due: 0,
        }
    }

    /// The seat of an account that still has the duties of one.
    pub fn seat(&self, account: &AccountId) -> Result<Seat, Error> {
        let position = self.seats.iter().position(|warden| warden.account == *account).ok_or(Error::Forbidden)?;
        if self.seats[position].standing != Standing::Seated {
            return Err(Error::Forbidden);
        }
        Ok(position as Seat + 1)
    }

    pub fn warden(&self, seat: Seat) -> Result<&Warden, Error> {
        usize::from(seat).checked_sub(1).and_then(|position| self.seats.get(position)).ok_or(Error::Invalid)
    }

    pub(crate) fn warden_mut(&mut self, seat: Seat) -> Result<&mut Warden, Error> {
        usize::from(seat).checked_sub(1).and_then(|position| self.seats.get_mut(position)).ok_or(Error::Invalid)
    }

    /// Whoever had a seat when `run` was started, so that it has the shares of it.
    pub fn holder(&self, seat: Seat, run: u64) -> Result<&Warden, Error> {
        let current = self.warden(seat)?;
        if current.from <= run {
            return Ok(current);
        }
        let before = |former: &&Former| former.seat == seat && former.warden.from <= run && run < former.until;
        self.former.iter().find(before).map(|former| &former.warden).ok_or(Error::Corrupt)
    }

    fn holder_mut(&mut self, seat: Seat, run: u64) -> Result<&mut Warden, Error> {
        if self.warden(seat)?.from <= run {
            return self.warden_mut(seat);
        }
        let before = |former: &&mut Former| former.seat == seat && former.warden.from <= run && run < former.until;
        self.former.iter_mut().find(before).map(|former| &mut former.warden).ok_or(Error::Corrupt)
    }

    /// The warden that was drawn for this seat when the cohort was.
    pub fn first(&self, seat: Seat) -> Result<&Warden, Error> {
        let first = self.former.iter().find(|former| former.seat == seat).map(|former| &former.warden);
        first.map_or_else(|| self.warden(seat), Ok)
    }

    /// Its wardens, and those that they replaced.
    pub fn everyone(&self) -> impl Iterator<Item = &Warden> {
        self.seats.iter().chain(self.former.iter().map(|former| &former.warden))
    }

    /// The share keys of those who had the seats at `run`, by seat.
    pub fn share_keys(&self, run: u64) -> Result<Vec<Bytes32>, Error> {
        (1..=self.seats.len() as Seat).map(|seat| Ok(self.holder(seat, run)?.share_key)).collect()
    }

    /// The batch of `run`, which is there as long as the cohort needs its shares.
    pub(crate) fn batch(&mut self, run: u64) -> Result<&mut Batch, Error> {
        self.batches.iter_mut().find(|batch| batch.run == run).ok_or(Error::Corrupt)
    }

    /// Forgets batches that nothing needs.
    pub(crate) fn tidy(&mut self) {
        self.batches.retain(|batch| batch.secrets > 0 || batch.events > 0);
    }

    /// Whether every seat's warden has its shares of everything the cohort still needs.
    pub fn settled(&self) -> bool {
        let last = self.seats.iter().map(|warden| warden.from).max().unwrap_or(0);
        self.batches.iter().all(|batch| batch.run >= last)
    }

    /// What its seats have at stake no longer vouches for new secrets.
    pub(crate) fn close(&mut self) {
        self.phase = Phase::Closed;
    }

    /// The seat does not answer. The cohort takes no more secrets once another such seat would leave it at the
    /// threshold, or once it has too few wardens to anchor a run.
    pub(crate) fn lose(&mut self, seat: Seat, config: &Config) -> Result<(), Error> {
        self.warden_mut(seat)?.standing = Standing::Lost;
        let seated = self.seats.iter().filter(|warden| warden.standing == Standing::Seated).count();
        if seated <= config.params.t() + 1 || seated < config.quorum.into() {
            self.close();
        }
        Ok(())
    }

    /// Takes the bond of whoever is at fault with its share of `run`, but for `covers`, what covers active secrets that
    /// count on every seat's. Returns how much. If it still has the seat, the cohort takes no more secrets, since the seat
    /// no longer covers them.
    pub(crate) fn exclude(&mut self, seat: Seat, run: u64, covers: u128) -> Result<u128, Error> {
        let warden = self.holder_mut(seat, run)?;
        let taken = warden.bond.saturating_sub(covers);
        warden.bond -= taken;
        warden.standing = Standing::Excluded;
        if self.warden(seat)?.from <= run {
            self.close();
        }
        Ok(taken)
    }

    /// Every seat that had the shares of `run` pays `amount` of its bond, or what it has. Returns how much in all.
    pub(crate) fn charge(&mut self, run: u64, amount: u128) -> Result<u128, Error> {
        let mut all = 0u128;
        for seat in 1..=self.seats.len() as Seat {
            let warden = self.holder_mut(seat, run)?;
            let charged = warden.bond.min(amount);
            warden.bond -= charged;
            all = all.checked_add(charged).ok_or(Error::Corrupt)?;
        }
        Ok(all)
    }

    /// Active secrets worth `amount` of each seat's bond need it no more. Returns what is taken of it: what was left to
    /// those at fault, because it covered these too.
    pub(crate) fn uncover(&mut self, amount: u128) -> Result<u128, Error> {
        self.held = self.held.checked_sub(amount).ok_or(Error::Corrupt)?;
        let (held, mut all) = (self.held, 0u128);
        let everyone = self.seats.iter_mut().chain(self.former.iter_mut().map(|former| &mut former.warden));
        for warden in everyone.filter(|warden| warden.standing == Standing::Excluded) {
            let taken = warden.bond.saturating_sub(held);
            warden.bond -= taken;
            all = all.checked_add(taken).ok_or(Error::Corrupt)?;
        }
        Ok(all)
    }
}
