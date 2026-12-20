//! The rules of the `wardens` program, apart from LEZ: the program and its clients run the same code.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod anchor;
pub mod bond;
pub mod draw;
mod hash;
pub mod merkle;
pub mod message;
pub mod pool;
pub mod program;
pub mod store;
pub mod tokens;
pub mod transcript;

/// A LEZ account.
pub type AccountId = [u8; 32];
