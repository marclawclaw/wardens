//! Cohorts and their seats.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_threshold::Seat;

use crate::pool::Node;
use crate::program::{Config, Error};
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
    /// In the order drawn. A seat never goes to another warden because its own is away.
    pub seats: Vec<Warden>,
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

    /// Takes the bond of a seat at fault, but for `covers`, what covers active secrets that count on every seat's. Returns
    /// how much. The cohort takes no more secrets, since this seat no longer covers them.
    pub(crate) fn exclude(&mut self, seat: Seat, covers: u128) -> Result<u128, Error> {
        let warden = self.warden_mut(seat)?;
        let taken = warden.bond.saturating_sub(covers);
        warden.bond -= taken;
        warden.standing = Standing::Excluded;
        self.close();
        Ok(taken)
    }
}
