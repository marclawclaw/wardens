//! Wardens' threshold engine.
//!
//! A secret is an Ed25519 scalar `s` that exists only as shares `s_i`, one per seat of a cohort, any `t` of which
//! determine it. This crate makes shares ([`dkg`]), moves them ([`release`] for handovers, [`repair`], [`reshare`]),
//! renews them ([`refresh`]), computes with them ([`derive`]) and gives them to a recipient ([`release`]).
//!
//! Every message can be checked by anyone or, where it is encrypted, disputed by its receiver with evidence anyone can
//! check, so a fault always names a seat. The types of shares and public keys, the Lagrange coefficients and the repair
//! arithmetic are `frost-core`'s. Its DKG and refresh are not used: they abort on the first bad dealer and leave nobody
//! to blame.
//!
//! The crate does no I/O and reads no clock. Callers agree on the set of messages, and **must drop any message whose seat
//! is not its sender's**: the seat in a message is only what the message says. The proofs in it do not authenticate it,
//! so a message taken from anyone else would have an honest seat blamed.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

mod channel;
mod dealing;
pub mod derive;
pub mod dkg;
pub mod evidence;
mod group;
mod hash;
pub mod possession;
mod proof;
pub mod refresh;
pub mod release;
pub mod repair;
pub mod reshare;
pub mod share_key;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use core::fmt;

pub use channel::{EncryptionSecret, Ephemeral, Opening, Operation, Scope};
pub use dealing::{Complaint, Deal, DealtSecret, Qualified, Recipients, Round};
pub use group::{interpolate_public, publics, Params, Point, WireScalar, MAX_SEATS};
pub use proof::{Dleq, Schnorr};

/// The FROST ciphersuite whose types the engine uses.
pub type Suite = frost_ed25519::Ed25519Sha512;
/// One seat's share of one secret.
pub type KeyPackage = frost_core::keys::KeyPackage<Suite>;
/// A secret's public key `P` and every seat's public share `Y_i`.
pub type PublicKeyPackage = frost_core::keys::PublicKeyPackage<Suite>;

/// A seat of a cohort, from 1 to `n`. Its share is the polynomial's value there.
pub type Seat = u16;
/// A secret's id: its request's id on LEZ.
pub type SecretId = [u8; 32];

/// Why a seat is at fault. All but [`Fault::BadShare`] show in the message itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The message does not have the shape the run calls for.
    Malformed,
    /// The sender did not prove that it made the key it encrypted with.
    EphemeralProof,
    /// A dealer did not prove that it knows its constant term.
    ConstantProof,
    /// A constant term is not the one the operation requires.
    WrongConstant,
    /// The public parts do not add up to what the sender's public share requires.
    WrongParts,
    /// A derived value's proof fails.
    ValueProof,
    /// A seat the run cannot do without sent nothing.
    Missing,
    /// Two different messages from one seat in one run.
    Equivocated,
    /// The scalar encrypted to this seat does not match its public counterpart.
    BadShare { seat: Seat, item: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// `2 <= t <= n <= MAX_SEATS` does not hold.
    InvalidParams,
    /// A seat outside the cohort, or one repeated where seats must differ.
    InvalidSeat,
    /// No secrets, repeated secrets, or inputs of different lengths.
    InvalidBatch,
    /// An encryption key or a derivation point that is the identity.
    InvalidKey,
    /// Too few usable messages, with the seats at fault.
    NotEnough { needed: usize, have: usize, faults: Vec<(Seat, Fault)> },
    /// The run cannot finish without these seats' messages: start it again without them.
    Blamed(Vec<(Seat, Fault)>),
    /// The complaint is not evidence: its proof fails or it names nothing in the run.
    InvalidComplaint,
    /// The scope is another operation's.
    WrongOperation,
    /// The result does not match the public data. The inputs do not belong together.
    Inconsistent,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

impl core::error::Error for Error {}

/// What a valid complaint shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The accused sent a scalar that does not match its public counterpart.
    Upheld(Fault),
    /// The scalar was right: the complaint is the accuser's fault.
    Unfounded,
}
