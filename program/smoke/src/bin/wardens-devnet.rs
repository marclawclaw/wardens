//! A `wardens` program to try wardens with: deploys it to a LEZ v0.4.1 sequencer with short periods, gives the wardens'
//! accounts funds, and posts beacon values until it is stopped. Never for a real network: whoever runs this is the beacon.
//!
//! ```text
//! LEE_WALLET_HOME_DIR=<wallet> wardens-devnet <payer> <seats> <threshold> <funds> <account>...
//! ```
//!
//! The wallet has the keys of all the accounts. Once all is ready, it prints `devnet: <the program's id in hex>`.
#[allow(dead_code)] // The smoke test uses more of it.
#[path = "../client.rs"]
mod client;

use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use client::{now_ms, Client};
use lee::AccountId;
use rand::{rngs::OsRng, RngCore as _};
use wardens_core::message::Instruction;
use wardens_core::program::{Caller, Config};
use wardens_core::tokens::Asset;
use wardens_threshold::Params;

const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;

fn account(text: &str) -> Result<AccountId> {
    text.trim_start_matches("Public/").parse().map_err(|e| anyhow!("{text}: {e:?}"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [payer, n, t, funds, accounts @ ..] = &args[..] else {
        bail!("usage: wardens-devnet <payer> <seats> <threshold> <funds> <account>...")
    };
    let (payer, n, t, funds) = (account(payer)?, n.parse::<u16>()?, t.parse::<u16>()?, funds.parse::<u128>()?);
    let accounts = accounts.iter().map(|text| account(text)).collect::<Result<Vec<_>>>()?;
    let mut client = Client::new(payer).await?;
    client.adopt(&accounts);
    client.program = client.deploy("wardens", wardens_methods::WARDENS_ELF).await?;
    let me = Caller::Account(*payer.value());
    let config = Config {
        program: *client.program.value(),
        params: Params::new(n, t).map_err(|e| anyhow!("{e:?}"))?,
        margin: 150,
        asset: Asset::Native,
        seat_bond: 1_000_000,
        capacity_target: 500_000,
        draw_time: 10 * MINUTE,
        ready_time: 5 * MINUTE,
        ready_quorum: n.min(t + 2),
        fee: 10_000,
        fine: 1_000,
        reward: 25,
        leak_reward: 50,
        summons_fee: 100,
        answer_time: 5 * MINUTE,
        beacon_source: me,
        beacon_margin: SECOND,
        unbonding_time: 11 * MINUTE,
        quorum: n.min(t + 1),
        run_time: 60 * MINUTE,
        challenge_time: 2 * MINUTE,
        generation_time: 600 * MINUTE,
        release_time: 10 * MINUTE,
        event_time: MINUTE,
        event_fee: 100,
    };
    client.send("initialize", payer, Instruction::Initialize(config)).await?;
    for account in accounts {
        client.fund(&Asset::Native, account, funds).await?;
    }
    println!("devnet: {}", client.program.value().iter().map(|byte| format!("{byte:02x}")).collect::<String>());
    loop {
        let mut entropy = [0; 32];
        OsRng.fill_bytes(&mut entropy);
        let post = Instruction::PostBeacon { entropy, made_at: now_ms()? - client::LAG };
        if let Err(error) = client.send("post a beacon value", payer, post).await {
            eprintln!("{error:#}");
        }
        tokio::time::sleep(Duration::from_secs(15)).await;
    }
}
