//! `auction`, an example application that keeps its keys with Wardens: a sealed-bid auction. This is what it is sent, what
//! it keeps, and its rules. Its program, `methods/guest/src/bin/auction.rs`, only runs them.
//!
//! Each auction has a key that the wardens make and nobody holds, and bids are encrypted to it. Only this program can
//! have the key released, and it does so only after closing time. So nobody can read a bid before then, the seller
//! included, and nobody can keep a bid closed afterwards, its bidder included. The key is released to everyone: its
//! recipient is a key whose private half is public, [`EVERYONE`]. Whoever opens the release hands the secret to the
//! program, which checks it, opens all bids and works out the winner.
#![no_std]
extern crate alloc;

mod seal;

use alloc::string::String;
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
pub use seal::{open, seal, secret_of, Sealed};
use wardens_core::message::{Claim, Instruction};
use wardens_core::program::{Action, Actions, Caller, Request, Secret, State, MAX_CLOCK_SKEW};
use wardens_core::AccountId;

/// The seed of the account, of the auction program, that keeps the auctions.
pub const STATE_SEED: [u8; 32] = [0; 32];
/// The private half of the key that auctions' secrets are released to: 8. Anyone can open such a release.
pub const EVERYONE: [u8; 32] = {
    let mut eight = [0; 32];
    eight[0] = 8;
    eight
};
/// Its public half as a request names it, which is an eighth of it: the curve's base point.
const TO_EVERYONE: [u8; 32] = {
    let mut base = [0x66; 32];
    base[0] = 0x58;
    base
};
/// What an auction's secret is said to be worth to the wardens' bonds. No money moves in this example.
const VALUE: u128 = 1_000;
/// The bids that one transaction can open: see `docs/cycles.md`.
pub const MAX_BIDS: usize = 8;
pub const MAX_TITLE: usize = 80;
/// Milliseconds.
pub const MIN_LENGTH: u64 = 60_000;
pub const MAX_LENGTH: u64 = 30 * 24 * 3_600_000;

/// What Wardens' root needs besides the instruction: the time, and the records it reads, from a dry run.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct Call {
    pub now: u64,
    pub claims: Vec<Claim>,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub enum Command {
    /// Once: the `wardens` program to use.
    Setup { wardens: AccountId },
    /// The seller signs. `secret` is the id that Wardens give the request, from a dry run: [`Command::Start`] fails if it
    /// is not. `payer` signs the payment of the fee.
    Open { lot: Lot, payer: AccountId, capacities: [u8; 32], secret: [u8; 32], call: Call },
    /// Anyone, once the wardens have made the key: the program reads it from Wardens, and bids are taken from now on.
    Start { number: u32, now: u64 },
    /// The bidder signs. It takes the place of an earlier bid of theirs.
    Bid { number: u32, bidder: AccountId, sealed: Sealed, now: u64 },
    /// Anyone, after closing time: the wardens release the key. `payer` signs the payment for that.
    Close { number: u32, payer: AccountId, call: Call },
    /// Anyone, with the secret that the wardens released.
    Settle { number: u32, secret: [u8; 32] },
}

/// What is for sale.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Lot {
    pub seller: AccountId,
    pub title: String,
    /// A lower bid does not win.
    pub reserve: u128,
    /// For how long bids are taken, in milliseconds.
    pub length: u64,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Auction {
    pub lot: Lot,
    /// The id of its secret on Wardens.
    pub secret: [u8; 32],
    pub stage: Stage,
    /// The earliest first.
    pub bids: Vec<Bid>,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub enum Stage {
    /// The wardens are making its key.
    Making,
    Bidding {
        key: [u8; 32],
        closes: u64,
    },
    /// Bidding is over, and the wardens are releasing the key.
    Opening {
        key: [u8; 32],
    },
    Over {
        /// What each bid was, in their order. `None` for one that is no sealed amount of its bidder's.
        amounts: Vec<Option<u128>>,
        /// The position of the bid that won: the highest, and of equal ones the earliest.
        winner: Option<u32>,
    },
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Bid {
    pub bidder: AccountId,
    pub sealed: Sealed,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Auctions {
    pub wardens: AccountId,
    pub auctions: Vec<Auction>,
    /// The auction whose key is being read, and when that was asked for.
    pub reading: Option<(u32, u64)>,
}

/// What the program does next, once the auctions are stored.
#[derive(Clone, Debug)]
#[allow(clippy::large_enum_variant)] // Handled one at a time.
pub enum Then {
    Nothing,
    /// Only if the transaction is in a block from `from` until before `until`.
    Within {
        from: u64,
        until: u64,
    },
    /// Read the record of a secret from Wardens, at a time as for [`Then::Within`].
    Read {
        secret: [u8; 32],
        from: u64,
        until: u64,
    },
    /// Send Wardens an instruction. They see to it that `call.now` is the time.
    Tell {
        instruction: Instruction,
        call: Call,
    },
}

type Refusal = &'static str;

fn check(holds: bool, refusal: Refusal) -> Result<(), Refusal> {
    holds.then_some(()).ok_or(refusal)
}

/// The auction's own reference in its request.
fn context(number: u32) -> [u8; 32] {
    let mut context = [0; 32];
    context[..4].copy_from_slice(&number.to_le_bytes());
    context[4..11].copy_from_slice(b"auction");
    context
}

/// What the program asks of Wardens for auction `number`. It names no raiser, so that only the program itself can have
/// the secret released.
pub fn request(number: u32, payer: AccountId, capacities: [u8; 32]) -> Instruction {
    let actions = Actions::of(&[Action::Release]);
    let (recipient, value, context) = (TO_EVERYONE, VALUE, context(number));
    Instruction::RequestSecret(Request { actions, raiser: None, recipient, value, context, payer, capacities })
}

/// The release of an auction's secret.
pub fn release(secret: [u8; 32], payer: AccountId) -> Instruction {
    Instruction::RaiseEvent { secret, action: Action::Release, point: None, payer }
}

impl Auctions {
    pub fn new(wardens: AccountId) -> Self {
        Self { wardens, auctions: Vec::new(), reading: None }
    }

    pub fn get(&self, number: u32) -> Result<&Auction, Refusal> {
        self.auctions.get(number as usize).ok_or("there is no such auction")
    }

    /// Carries out a command. `signed` says whether an account signed it.
    pub fn run(&mut self, command: Command, signed: impl Fn(&AccountId) -> bool) -> Result<Then, Refusal> {
        let number = match &command {
            Command::Setup { .. } => return Err("it is set up already"),
            Command::Open { .. } => self.auctions.len() as u32,
            Command::Start { number, .. }
            | Command::Bid { number, .. }
            | Command::Close { number, .. }
            | Command::Settle { number, .. } => *number,
        };
        if let Command::Open { lot, payer, capacities, secret, call } = command {
            check(signed(&lot.seller), "the seller signs")?;
            check(!lot.title.trim().is_empty() && lot.title.len() <= MAX_TITLE, "a title has 1 to 80 bytes")?;
            check((MIN_LENGTH..=MAX_LENGTH).contains(&lot.length), "bids are taken for a minute to 30 days")?;
            self.auctions.push(Auction { lot, secret, stage: Stage::Making, bids: Vec::new() });
            return Ok(Then::Tell { instruction: request(number, payer, capacities), call });
        }
        let auction = self.auctions.get_mut(number as usize).ok_or("there is no such auction")?;
        match (command, &auction.stage) {
            (Command::Start { now, .. }, Stage::Making) => {
                self.reading = Some((number, now));
                Ok(Then::Read { secret: auction.secret, from: now, until: now.saturating_add(MAX_CLOCK_SKEW) })
            }
            (Command::Start { .. }, _) => Err("the auction has started already"),
            (Command::Bid { bidder, sealed, now, .. }, &Stage::Bidding { closes, .. }) => {
                check(signed(&bidder), "the bidder signs")?;
                check(now < closes, "the bidding is over")?;
                // A new bid goes last: of equal ones, the earliest wins.
                auction.bids.retain(|bid| bid.bidder != bidder);
                check(auction.bids.len() < MAX_BIDS, "the auction has all the bids it can take")?;
                auction.bids.push(Bid { bidder, sealed });
                Ok(Then::Within { from: now, until: closes.min(now.saturating_add(MAX_CLOCK_SKEW)) })
            }
            (Command::Bid { .. }, _) => Err("the auction is not taking bids"),
            (Command::Close { payer, call, .. }, &Stage::Bidding { key, closes }) => {
                check(call.now >= closes, "the auction still takes bids")?;
                auction.stage = Stage::Opening { key };
                Ok(Then::Tell { instruction: release(auction.secret, payer), call })
            }
            (Command::Close { .. }, _) => Err("the auction is not taking bids"),
            (Command::Settle { secret, .. }, Stage::Opening { key }) => {
                let secret = secret_of(key, &secret).ok_or("this is not the auction's secret")?;
                let opened = auction.bids.iter().map(|bid| open(&secret, key, &bid.bidder, &bid.sealed));
                let amounts: Vec<_> = opened.collect();
                let winner = winner(&amounts, auction.lot.reserve);
                auction.stage = Stage::Over { amounts, winner };
                Ok(Then::Nothing)
            }
            (Command::Settle { .. }, _) => Err("the auction's bids are not being opened"),
            (Command::Setup { .. } | Command::Open { .. }, _) => unreachable!("done above"),
        }
    }

    /// What Wardens hold of the secret being read: its key, once it is made. It must be the auction's own secret, asked
    /// for by this program. Bids are taken from now on.
    pub fn learn(&mut self, program: AccountId, secret: &Secret) -> Result<(), Refusal> {
        let (number, now) = self.reading.take().ok_or("a reply to no read")?;
        let auction = self.auctions.get_mut(number as usize).ok_or("there is no such auction")?;
        check(secret.requester == Caller::Program(program), "another's secret")?;
        check(secret.context == context(number), "another auction's secret")?;
        let State::Active { key, .. } = secret.state else { return Err("the wardens have not made the key yet") };
        auction.stage = Stage::Bidding { key, closes: now.saturating_add(auction.lot.length) };
        Ok(())
    }
}

fn winner(amounts: &[Option<u128>], reserve: u128) -> Option<u32> {
    let mut best: Option<(u32, u128)> = None;
    for (at, amount) in (0..).zip(amounts) {
        if let Some(amount) = amount.filter(|amount| *amount >= reserve && best.is_none_or(|(_, most)| *amount > most))
        {
            best = Some((at, amount));
        }
    }
    best.map(|(at, _)| at)
}

#[cfg(test)]
mod tests;
