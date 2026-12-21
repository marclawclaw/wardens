//! The rules of the `wardens` program, apart from LEZ: the program and its clients run the same code.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod anchor;
pub mod bond;
pub mod cohort;
pub mod draw;
pub mod formation;
mod hash;
pub mod lifecycle;
pub mod merkle;
pub mod message;
pub mod pool;
pub mod program;
pub mod release;
pub mod store;
pub mod summons;
#[cfg(test)]
mod testing;
pub mod tokens;
pub mod transcript;

/// A LEZ account.
pub type AccountId = [u8; 32];
