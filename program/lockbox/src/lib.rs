//! `lockbox`, an example application that keeps its keys with Wardens: what it is sent and what it keeps. Its program is
//! `methods/guest/src/bin/lockbox.rs`.
//!
//! Whoever opens a box names the one who may open it once it is due, its recipient. The wardens make the box's key, and
//! nobody holds it; the box's address is the key's public point `P`, which the program reads from Wardens. A referee
//! says when a box is due, and only then does the program have the key released to the recipient. The referee may
//! instead hand a box to another key. The owner may cancel a box that is not due, and ask for tags `s·H` of points of its
//! choice.
//!
//! The rules are made up. What matters is where they are: in the application's program, in front of its calls to
//! Wardens, which know nothing of them.
#![no_std]
extern crate alloc;

use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use wardens_core::message::Claim;

/// The seed of the account, of the lockbox program, that keeps the boxes.
pub const STATE_SEED: [u8; 32] = [0; 32];

/// What Wardens' root needs besides the instruction: the time, and the records it reads, from a dry run.
#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub struct Call {
    pub now: u64,
    pub claims: Vec<Claim>,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug)]
pub enum Command {
    /// Once: the `wardens` program to use, and the referee's account.
    Setup { wardens: [u8; 32], referee: [u8; 32] },
    /// The owner signs. `secret` is the id that Wardens give the request, from a dry run: [`Command::Learn`] fails if it
    /// is not. `payer` signs the payment of the fee.
    Open {
        owner: [u8; 32],
        recipient: [u8; 32],
        value: u128,
        payer: [u8; 32],
        capacities: [u8; 32],
        secret: [u8; 32],
        call: Call,
    },
    /// Anyone: reads the box's secret from Wardens, and keeps its key once it is made.
    Learn { number: u32 },
    /// The referee says that the box is due.
    Due { number: u32 },
    /// Anyone, once the box is due: the wardens release its key to the recipient.
    Release { number: u32, payer: [u8; 32], call: Call },
    /// The referee hands the box to another key, `to`.
    Hand { number: u32, to: [u8; 32], payer: [u8; 32], call: Call },
    /// The owner asks for the tag of a point.
    Tag { number: u32, point: [u8; 32], payer: [u8; 32], call: Call },
    /// The owner cancels a box that is not due.
    Cancel { number: u32, payer: [u8; 32], call: Call },
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct LockBox {
    pub owner: [u8; 32],
    pub recipient: [u8; 32],
    pub secret: [u8; 32],
    /// Its address, once the wardens have made its key.
    pub key: Option<[u8; 32]>,
    pub due: bool,
    pub over: bool,
}

#[derive(BorshSerialize, BorshDeserialize, Clone, Debug, Default)]
pub struct Boxes {
    pub wardens: [u8; 32],
    pub referee: [u8; 32],
    pub boxes: Vec<LockBox>,
    /// The box whose secret is being read.
    pub reading: Option<u32>,
}

/// The box's own reference in its request.
pub fn context(number: u32) -> [u8; 32] {
    let mut context = [0; 32];
    context[..4].copy_from_slice(&number.to_le_bytes());
    context[4..11].copy_from_slice(b"lockbox");
    context
}
