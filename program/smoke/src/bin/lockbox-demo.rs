//! The users of `lockbox`, the example application, against a cohort of real wardens: it deploys the lockbox and opens
//! boxes, and once told to, has them used. The wardens do the rest, from what they see on LEZ.
//!
//! ```text
//! LEE_WALLET_HOME_DIR=<wallet> lockbox-demo <payer> <wardens program> <recipient key> <boxes> <go file>
//! ```
//!
//! It prints `box <number>: <secret>` for each box it opens. Once all are active and `<go file>` is there, its owner asks
//! for a tag of box 1, the referee says that box 0 is due and anyone has it released to the recipient, the referee hands
//! box 2 to a key of the demo's own, which opens it, and the owner cancels box 1. It prints `released: <secret>` when the
//! recipient can open box 0, and `lockbox: done` at the end.
#[allow(dead_code)]
#[path = "../app.rs"]
mod app;
#[allow(dead_code)] // The smoke test uses more of it.
#[path = "../client.rs"]
mod client;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Result};
use app::App;
use client::Client;
use lee::AccountId;
use lockbox::Command;
use rand::rngs::OsRng;
use wardens_core::message::Instruction;
use wardens_core::program::{Action, Head, Secret, State};
use wardens_core::release::{self, Event, Gift, Given};
use wardens_threshold::release::open_right_shares;
use wardens_threshold::{EncryptionSecret, Point};

fn hex32(text: &str) -> Result<[u8; 32]> {
    let bytes: Vec<u8> = (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2).unwrap_or("zz"), 16))
        .collect::<Result<_, _>>()?;
    bytes.try_into().map_err(|_| anyhow!("{text}: not 32 bytes"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Waits up to `seconds` until `check` gives something.
async fn until<T>(what: &str, seconds: u64, mut check: impl AsyncFnMut() -> Result<Option<T>>) -> Result<T> {
    for _ in 0..seconds / 5 {
        if let Some(found) = check().await? {
            return Ok(found);
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    bail!("{what}: not in {seconds} s")
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [payer, program, recipient, boxes, go] = &args[..] else {
        bail!("usage: lockbox-demo <payer> <wardens program> <recipient key> <boxes> <go file>")
    };
    let payer: AccountId = payer.trim_start_matches("Public/").parse().map_err(|e| anyhow!("payer: {e:?}"))?;
    let (recipient, boxes, go) = (hex32(recipient)?, boxes.parse::<u32>()?, PathBuf::from(go));
    ensure!(boxes >= 3, "it takes three boxes");
    let mut client = Client::new(payer).await?;
    client.program = AccountId::new(hex32(program)?);
    let app = App::deploy(&mut client, wardens_methods::LOCKBOX_ELF).await?;
    println!("lockbox: {}", hex(app.program.value()));
    let mut secrets = Vec::new();
    for number in 0..boxes {
        let secret = app.open(&mut client, number, recipient, payer, &[app.owner]).await?;
        let secret = secret.ok_or(anyhow!("open box {number}: reverted"))?;
        println!("box {number}: {}", hex(&secret));
        secrets.push(secret);
    }
    let first = secrets[0];
    until("the boxes have keys", 7200, async || {
        Ok(matches!(client.read::<Secret>(&first).await?.state, State::Active { .. }).then_some(()))
    })
    .await?;
    let mut keys = Vec::new();
    for number in 0..3 {
        // A box is ready to read once its batch is active, and they are made in batches.
        let key = until("a box's key", 7200, async || Ok(app.learn(&mut client, number).await.ok())).await?;
        println!("box {number} is at {}", hex(&key));
        keys.push(Point::from_bytes(key).ok_or(anyhow!("a wrong key"))?);
    }
    until("the go file", 7200, async || Ok(go.exists().then_some(()))).await?;

    let config = client.read::<Head>(&()).await?.config;
    let (t, payer) = (config.params.t(), *payer.value());
    let base = EncryptionSecret::random(&mut OsRng).public().eighth();
    let tag = |call| Command::Tag { number: 1, point: base, payer, call };
    let raise = Instruction::RaiseEvent { secret: secrets[1], action: Action::Derive, point: Some(base), payer };
    let tagged = app.raise(&mut client, "ask for a tag", &[app.owner], raise, tag).await?;
    let tagged = tagged.ok_or(anyhow!("ask for a tag: reverted"))?;
    let done = until("the tag", 1800, async || Ok(client.read::<Event>(&tagged).await?.done)).await?;
    println!("box 1 gave a tag, from the parts of seats {done:?}");

    ensure!(app.due(&mut client, 0, app.referee).await?, "say a box is due: reverted");
    let release = Instruction::RaiseEvent { secret: secrets[0], action: Action::Release, point: None, payer };
    let open = |call| Command::Release { number: 0, payer, call };
    let released = app.raise(&mut client, "release a box", &[], release, open).await?;
    released.ok_or(anyhow!("release a box: reverted"))?;
    println!("box 0 is due, and released");

    let heir = EncryptionSecret::random(&mut OsRng);
    let to = heir.public().eighth();
    let hand = |call| Command::Hand { number: 2, to, payer, call };
    let named = Instruction::RaiseEvent { secret: secrets[2], action: Action::ReleaseToNamed, point: Some(to), payer };
    let handed = app.raise(&mut client, "hand a box to another key", &[app.referee], named, hand).await?;
    let handed = handed.ok_or(anyhow!("hand a box: reverted"))?;
    let event: Event = client.read(&handed).await?;
    let scope = release::scope(&config, handed, &event);
    // Some only if it is the secret under the box's key.
    until("box 2's shares", 1800, async || {
        let mut given = Vec::new();
        for seat in config.params.seats() {
            if let Some(Gift { given: Given::Share(share), .. }) = client.find::<Gift>(&(handed, seat)).await? {
                given.push(share);
            }
        }
        if given.len() < t {
            return Ok(None);
        }
        open_right_shares(&scope, &secrets[2], &keys[2], t, &given, &heir).map_err(|e| anyhow!("{e:?}"))
    })
    .await?;
    println!("box 2 was handed to another key, which opened it");

    println!("released: {}", hex(&secrets[0]));
    until("the releases are over", 1800, async || {
        let over = |state| matches!(state, State::Over { .. });
        let zero = over(client.read::<Secret>(&secrets[0]).await?.state);
        Ok((zero && over(client.read::<Secret>(&secrets[2]).await?.state)).then_some(()))
    })
    .await?;
    let cancel = |call| Command::Cancel { number: 1, payer, call };
    let retire = Instruction::RaiseEvent { secret: secrets[1], action: Action::Retire, point: None, payer };
    let done = app.raise(&mut client, "cancel a box", &[app.owner], retire, cancel).await?;
    ensure!(done.is_some(), "cancel a box: reverted");
    ensure!(matches!(client.read::<Secret>(&secrets[1]).await?.state, State::Over { .. }), "box 1 is not over");
    println!("lockbox: done");
    Ok(())
}
