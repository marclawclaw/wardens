//! The rules of the `wardens` program, apart from LEZ: the program and its clients run the same code.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod draw;
mod hash;
pub mod pool;
pub mod program;
pub mod store;

/// A LEZ account.
pub type AccountId = [u8; 32];
