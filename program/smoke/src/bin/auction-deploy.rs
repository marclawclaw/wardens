//! Deploys `auction`, an example application, and sets it up for a `wardens` program. Its app, `examples/auction`, does
//! the rest.
//!
//! ```text
//! LEE_WALLET_HOME_DIR=<wallet> auction-deploy <payer> <wardens program>
//! ```
//!
//! At the end it prints `auction: <the program's id in hex>`.
#[allow(dead_code)] // The smoke test uses more of it.
#[path = "../client.rs"]
mod client;

use anyhow::{anyhow, bail, ensure, Result};
use auction::{Command, STATE_SEED};
use client::Client;
use lee::{AccountId, Actor, PublicAccountEvidence};
use lee_core::program::PdaSeed;

fn hex32(text: &str) -> Result<[u8; 32]> {
    let digits = |at| text.get(at..at + 2).and_then(|pair| u8::from_str_radix(pair, 16).ok());
    let bytes: Option<Vec<u8>> = (0..text.len()).step_by(2).map(digits).collect();
    bytes.and_then(|bytes| bytes.try_into().ok()).ok_or_else(|| anyhow!("{text}: not 32 bytes in hex"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [payer, wardens] = &args[..] else { bail!("usage: auction-deploy <payer> <wardens program>") };
    let payer: AccountId = payer.trim_start_matches("Public/").parse().map_err(|e| anyhow!("payer: {e:?}"))?;
    let wardens = hex32(wardens)?;
    let mut client = Client::new(payer).await?;
    let program = client.deploy("auction", wardens_methods::AUCTION_ELF).await?;
    let state = Actor::new(AccountId::for_public_pda(&program, &PdaSeed::new(STATE_SEED)), program);
    let setup = borsh::to_vec(&Command::Setup { wardens })?;
    let evidence = vec![PublicAccountEvidence::Pda { program, seed: PdaSeed::new(STATE_SEED) }];
    ensure!(client.through("set up the auction", state, setup, &[], None, &[], evidence).await?, "not set up");
    println!("auction: {}", program.value().iter().map(|byte| format!("{byte:02x}")).collect::<String>());
    Ok(())
}
