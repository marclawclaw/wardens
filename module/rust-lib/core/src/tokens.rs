//! The calls that move bonds, to LEZ's native token program or to the token programs of `lez-programs` (73b901e).
//!
//! The root makes them, and a client needs to know which accounts they reach, so both build them here.
use alloc::vec::Vec;

use borsh::{BorshDeserialize, BorshSerialize};
use sha2::{Digest, Sha256};

use crate::hash::hash;
use crate::store::Payment;
use crate::AccountId;

/// What bonds are made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, BorshSerialize, BorshDeserialize)]
pub enum Asset {
    Native,
    /// A token, by the token program, the program of its associated holdings, and its definition.
    Token {
        program: AccountId,
        holdings: AccountId,
        definition: AccountId,
    },
}

const NATIVE_PROGRAM: AccountId = [0; 32];

// Their messages, up to the last that is used: borsh goes by position.

#[derive(BorshSerialize)]
enum NativeMessage {
    Transfer { to: AccountId, amount: u128 },
}

#[allow(dead_code)]
#[derive(BorshSerialize)]
enum TokenMessage {
    NewDefinition,
    InitializeHolding { definition: AccountId },
    Transfer { to: AccountId, amount: u128 },
}

#[derive(BorshSerialize)]
enum HoldingsMessage {
    Create { program: AccountId, owner: AccountId, definition: AccountId },
    Transfer { program: AccountId, definition: AccountId, to: AccountId, amount: u128 },
}

/// An account under a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Actor {
    pub account: AccountId,
    pub program: AccountId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Authority {
    /// Anyone may.
    None,
    /// The receiver is the account of the calling program with this seed.
    Seed([u8; 32]),
    /// The receiver signed the transaction.
    Signed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    pub to: Actor,
    pub message: Vec<u8>,
    pub authority: Authority,
}

/// Calls in order, and the other actors they reach.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub calls: Vec<Call>,
    pub reached: Vec<Actor>,
}

impl Plan {
    fn call(&mut self, account: AccountId, program: AccountId, message: &impl BorshSerialize, authority: Authority) {
        let message = borsh::to_vec(message).expect("writing to memory");
        self.calls.push(Call { to: Actor { account, program }, message, authority });
    }

    fn reach(&mut self, account: AccountId, program: AccountId) {
        self.reached.push(Actor { account, program });
    }
}

/// How LEZ derives a program's account from a seed.
pub type Derive<'a> = &'a dyn Fn(&AccountId, &[u8; 32]) -> AccountId;

fn escrow_seed() -> [u8; 32] {
    hash("escrow", &[])
}

/// The account of `program` that holds every bond.
pub fn escrow(program: &AccountId, derive: Derive) -> AccountId {
    derive(program, &escrow_seed())
}

/// The account that holds `owner`'s tokens.
pub fn holding(
    program: &AccountId,
    holdings: &AccountId,
    definition: &AccountId,
    owner: &AccountId,
    derive: Derive,
) -> AccountId {
    derive(
        holdings,
        &Sha256::new().chain_update(program).chain_update(owner).chain_update(definition).finalize().into(),
    )
}

/// The calls that make `payments` from and to the escrow of the program `own`.
pub fn plan(own: &AccountId, asset: &Asset, payments: &[Payment], derive: Derive) -> Plan {
    let mut plan = Plan::default();
    let escrow = escrow(own, derive);
    let as_escrow = || Authority::Seed(escrow_seed());
    for payment in payments {
        match (*asset, *payment) {
            (Asset::Native, Payment::In { from, amount }) => {
                // Only the seed lets the escrow's account into the transaction, so a call to it comes first.
                plan.call(escrow, NATIVE_PROGRAM, &NativeMessage::Transfer { to: escrow, amount: 0 }, as_escrow());
                let transfer = NativeMessage::Transfer { to: escrow, amount };
                plan.call(from, NATIVE_PROGRAM, &transfer, Authority::Signed);
            }
            (Asset::Native, Payment::Out { to, amount }) => {
                plan.call(escrow, NATIVE_PROGRAM, &NativeMessage::Transfer { to, amount }, as_escrow());
                plan.reach(to, NATIVE_PROGRAM);
            }
            (Asset::Token { program, holdings, definition }, Payment::In { from, amount }) => {
                plan.call(escrow, program, &TokenMessage::InitializeHolding { definition }, as_escrow());
                let transfer = HoldingsMessage::Transfer { program, definition, to: escrow, amount };
                plan.call(from, holdings, &transfer, Authority::Signed);
                plan.reach(definition, program);
                plan.reach(holding(&program, &holdings, &definition, &from, derive), program);
            }
            (Asset::Token { program, holdings, definition }, Payment::Out { to, amount }) => {
                let holding = holding(&program, &holdings, &definition, &to, derive);
                plan.call(to, holdings, &HoldingsMessage::Create { program, owner: to, definition }, Authority::None);
                plan.call(escrow, program, &TokenMessage::Transfer { to: holding, amount }, as_escrow());
                plan.reach(holding, program);
                plan.reach(definition, program);
            }
        }
    }
    plan
}
