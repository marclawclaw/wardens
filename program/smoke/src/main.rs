//! Deploys the `wardens` program to a LEZ v0.4.1 sequencer, seats a cohort and has it generate a batch of secrets:
//!
//! 1. a run whose anchor claims a wrong key, which anyone can show;
//! 2. a run in which a dealer cheats one seat, which that seat shows;
//! 3. an honest run, whose secrets become active.
//!
//! Along the way it sends messages the program must refuse. It prints what each transaction costs.
//!
//! ```text
//! LEE_WALLET_HOME_DIR=<wallet> wardens-smoke <payer> [<seats> <threshold> <secrets>]
//! ```
//!
//! Bonds are in LEZ's native token. With `TOKEN_BIN` and `HOLDINGS_BIN`, the token and ATA programs of `lez-programs`, they
//! are in a new token of those.
mod client;

use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Result};
use client::{now_ms, Client};
use curve25519_dalek::Scalar;
use lee::AccountId;
use rand::rngs::OsRng;
use wardens_core::anchor::{self, Challenge, Run, Stage, Warden};
use wardens_core::message::{Instruction, Message, Outcome};
use wardens_core::program::{Action, Caller, Capacities, Config, Error, EventType, Extension, Request, Secret, State};
use wardens_core::store;
use wardens_core::tokens::Asset;
use wardens_core::transcript::{Leaf, Transcript};
use wardens_threshold::{dkg, share_key, EncryptionSecret, Params, Recipients, Round, Seat, SecretId};

const CHALLENGE_TIME: u64 = 20_000;
const BEACON_MARGIN: u64 = 1_000;
const UNBONDING_TIME: u64 = 8_000;
const BOND: u128 = 1_000_000;

struct Smoke {
    client: Client,
    config: Config,
    wardens: Vec<AccountId>,
    keys: Vec<EncryptionSecret>,
    secrets: Vec<SecretId>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [payer, sizes @ ..] = &args[..] else { bail!("usage: wardens-smoke <payer> [<seats> <threshold> <secrets>]") };
    let sizes = sizes.iter().map(|size| size.parse()).collect::<Result<Vec<u16>, _>>()?;
    let (n, t, batch) = match sizes[..] {
        [] => (5, 3, 2),
        [n, t, batch] => (n, t, batch),
        _ => bail!("give all three sizes or none"),
    };
    let payer: AccountId = payer.trim_start_matches("Public/").parse().map_err(|e| anyhow!("payer: {e:?}"))?;
    let mut client = Client::new(payer).await?;
    client.program = client.deploy("wardens", wardens_methods::WARDENS_ELF).await?;
    let asset = match (std::env::var("TOKEN_BIN"), std::env::var("HOLDINGS_BIN")) {
        (Ok(token), Ok(holdings)) => client.token(&std::fs::read(token)?, &std::fs::read(holdings)?, BOND * 10).await?,
        _ => Asset::Native,
    };
    let me = Caller::Account(*payer.value());
    let config = Config {
        program: *client.program.value(),
        params: Params::new(n, t).map_err(|e| anyhow!("{e:?}"))?,
        margin: 150,
        asset,
        seat_bond: BOND,
        beacon_source: me,
        beacon_margin: BEACON_MARGIN,
        unbonding_time: UNBONDING_TIME,
        quorum: (n + t).div_ceil(2),
        run_time: 600_000,
        challenge_time: CHALLENGE_TIME,
    };
    let wrong = Config { program: [0; 32], ..config.clone() };
    client.refused("a configuration for another program", payer, Instruction::Initialize(wrong)).await?;
    client.send("initialize", payer, Instruction::Initialize(config.clone())).await?;
    let again = client.dry_run(me, &Instruction::Initialize(config.clone())).await;
    ensure!(matches!(again, Err(Error::Exists)), "started twice");

    bonds(&mut client, payer, &config).await?;

    let events = vec![EventType { action: Action::Release, raiser: me }];
    let extension = Extension { requesters: vec![me], events };
    let Outcome::Id(extension) =
        client.send("register extension", payer, Instruction::RegisterExtension(extension)).await?
    else {
        bail!("no extension id")
    };

    let keys: Vec<_> = (0..n).map(|_| EncryptionSecret::random(&mut OsRng)).collect();
    let wardens = client.accounts(n.into())?;
    let seats = wardens.iter().zip(&keys);
    let seats =
        seats.map(|(account, key)| Warden { account: *account.value(), share_key: *key.public().as_bytes() }).collect();
    client.send("open cohort", payer, Instruction::OpenCohort { seats }).await?;

    // The capacities do not change between the requests, so all share a snapshot.
    let snapshot: Capacities = client.read(&()).await?;
    let recipient = EncryptionSecret::random(&mut OsRng).public().eighth();
    let mut secrets = Vec::new();
    for i in 0..batch {
        let mut context = [0; 32];
        context[..2].copy_from_slice(&i.to_le_bytes());
        let request = Request { extension, events: vec![0], recipient, value: 1_000, context };
        let Outcome::Id(id) = client.send("request secret", payer, Instruction::RequestSecret(request)).await? else {
            bail!("no secret id")
        };
        secrets.push(id);
    }
    tokio::time::sleep(Duration::from_millis(BEACON_MARGIN + 1)).await;
    let post = Instruction::PostBeacon { entropy: [7; 32], made_at: now_ms()? - client::LAG };
    client.send("post beacon", payer, post).await?;
    for secret in &secrets {
        let assign = Instruction::Assign { secret: *secret, beacon: 0, snapshot: snapshot.clone() };
        let outcome = client.send("assign", payer, assign).await?;
        ensure!(outcome == Outcome::Assigned(Some(0)), "not assigned: {outcome:?}");
    }

    let mut smoke = Smoke { client, config, wardens, keys, secrets };
    smoke.wrong_key(payer).await?;
    smoke.wrong_share().await?;
    smoke.honest(payer).await?;
    smoke.client.report();
    Ok(())
}

/// The payer registers as a warden, adds to its bond, and takes part of it back.
async fn bonds(client: &mut Client, payer: AccountId, config: &Config) -> Result<()> {
    let key = EncryptionSecret::random(&mut OsRng);
    let proof = share_key::prove(&[&config.program, payer.value()], &key, &mut OsRng);
    let register = |bond| Instruction::Register { key: key.public().eighth(), proof, bond };
    let me = Caller::Account(*payer.value());
    ensure!(matches!(client.dry_run(me, &register(BOND - 1)).await, Err(Error::Bond)), "a bond under a seat's");
    client.send("register", payer, register(BOND)).await?;
    ensure!(client.escrowed(&config.asset).await? == BOND, "the bond is not in escrow");
    client.send("add to the bond", payer, Instruction::AddBond { amount: 500 }).await?;
    ensure!(client.escrowed(&config.asset).await? == BOND + 500, "the addition is not in escrow");
    client.send("unbond", payer, Instruction::Unbond { amount: BOND }).await?;
    let early = client.dry_run(me, &Instruction::CollectBond).await;
    ensure!(matches!(early, Err(Error::WrongState)), "a bond collected early");
    tokio::time::sleep(Duration::from_millis(UNBONDING_TIME)).await;
    client.send("collect the bond", payer, Instruction::CollectBond).await?;
    ensure!(client.escrowed(&config.asset).await? == 500, "the bond is still in escrow");
    println!("bonds go in and out");
    Ok(())
}

impl Smoke {
    /// Starts a run and generates the batch, off chain, with something done to the deals before anyone looks.
    async fn generate(
        &mut self,
        tamper: impl Fn(&mut Vec<wardens_threshold::Deal>),
    ) -> Result<(u64, Round, Transcript)> {
        let start = Instruction::StartRun { cohort: 0, secrets: self.secrets.clone() };
        let Outcome::Number(run) = self.client.send("start run", self.wardens[0], start).await? else {
            bail!("no run number")
        };
        let keys = self.keys.iter().map(EncryptionSecret::public).collect();
        let threshold = |e| anyhow!("{e:?}");
        let recipients = Recipients::new(self.config.params, keys).map_err(threshold)?;
        let round =
            Round::new(anchor::scope(&self.config, 0, run), self.secrets.clone(), recipients).map_err(threshold)?;
        let deal = |seat| dkg::deal(&round, seat, &mut OsRng).map_err(threshold);
        let mut deals = self.config.params.seats().map(deal).collect::<Result<Vec<_>>>()?;
        tamper(&mut deals);
        let qualified = dkg::qualify(&round, &deals, &[]).map_err(threshold)?;
        let transcript = Transcript::new(self.config.params, self.secrets.len(), &qualified).ok_or(anyhow!("deals"))?;
        Ok((run, round, transcript))
    }

    async fn accept(&mut self, run: u64, transcript: &Transcript) -> Result<()> {
        for warden in self.wardens[..usize::from(self.config.quorum)].iter().copied() {
            let accept = Instruction::Accept { cohort: 0, run, anchor: transcript.anchor() };
            self.client.send("accept anchor", warden, accept).await?;
        }
        Ok(())
    }

    fn find_fault(&self, run: u64, transcript: &Transcript) -> Result<Option<Challenge>> {
        let scope = anchor::scope(&self.config, 0, run);
        anchor::find_fault(&scope, &self.secrets, &transcript.anchor(), transcript).map_err(|e| anyhow!("{e:?}"))
    }

    async fn wrong_key(&mut self, payer: AccountId) -> Result<()> {
        let (run, _, mut transcript) = self.generate(|_| ()).await?;
        transcript.keys[0] = *EncryptionSecret::random(&mut OsRng).public().as_bytes();
        self.accept(run, &transcript).await?;
        let challenge = self.find_fault(run, &transcript)?.ok_or(anyhow!("the wrong key goes unnoticed"))?;
        ensure!(matches!(challenge, Challenge::Key { .. }), "another fault: {challenge:?}");
        let challenge = Instruction::Challenge { cohort: 0, run, challenge };
        let outcome = self.client.send("challenge: wrong `P`", payer, challenge).await?;
        ensure!(outcome == Outcome::Guilty((1..=self.config.quorum).collect()), "{outcome:?}");
        Ok(())
    }

    async fn wrong_share(&mut self) -> Result<()> {
        let n = self.config.params.n();
        let (run, round, transcript) =
            self.generate(|deals| deals[1].secrets[0].shares[n - 1].0 += Scalar::ONE).await?;
        ensure!(self.find_fault(run, &transcript)?.is_none(), "only the seat can see it");
        self.accept(run, &transcript).await?;
        let piece = |leaf| transcript.piece(leaf).ok_or(anyhow!("no such leaf"));
        let (header, dealt) = (piece(Leaf::Header(1))?, piece(Leaf::Dealt(0, 1))?);
        let key = borsh::from_slice::<wardens_core::transcript::Header>(&header.contents)?.key;
        let key = wardens_threshold::Point::from_bytes(key).ok_or(anyhow!("ephemeral key"))?;
        let seat = n as Seat;
        let opening = wardens_threshold::evidence::open(&round, 2, key, seat, &self.keys[n - 1], &mut OsRng)
            .ok_or(anyhow!("not the seat's key"))?;
        let challenge = Challenge::Share { secret: 0, dealer: 1, seat, header, dealt, opening };
        let challenge = Instruction::Challenge { cohort: 0, run, challenge };
        let outcome = self.client.send("challenge: wrong encrypted share", self.wardens[n - 1], challenge).await?;
        ensure!(outcome == Outcome::Guilty(vec![2]), "{outcome:?}");
        Ok(())
    }

    async fn honest(&mut self, payer: AccountId) -> Result<()> {
        let (run, _, transcript) = self.generate(|_| ()).await?;
        ensure!(self.find_fault(run, &transcript)?.is_none(), "an honest transcript has a fault");
        let accept = Instruction::Accept { cohort: 0, run, anchor: transcript.anchor() };
        self.client.unsigned("an acceptance the warden did not sign", payer, self.wardens[0], accept.clone()).await?;
        self.client
            .forged("an acceptance on a forged record", self.wardens[0], accept, &store::key::<Run>(&(0, run)))
            .await?;
        self.accept(run, &transcript).await?;

        let key = store::key::<Secret>(&self.secrets[0]);
        let held = self.client.fetch(&key).await?;
        let write = Message::Apply { key: key.clone(), expect: held, write: Some(vec![]) };
        self.client.direct("a write that does not come from the root", payer, &key, write).await?;

        let activate = Instruction::Activate { cohort: 0, run };
        let early = self.client.dry_run(Caller::Account(*payer.value()), &activate).await;
        ensure!(matches!(early, Err(Error::WrongState)), "active before the challenges are over");
        let Stage::Anchored { since, .. } = self.client.read::<Run>(&(0, run)).await?.stage else { bail!("no anchor") };
        let wait = (since + CHALLENGE_TIME + client::LAG).saturating_sub(now_ms()?);
        tokio::time::sleep(Duration::from_millis(wait)).await;
        self.client.send("activate", payer, activate).await?;
        for (item, id) in self.secrets.iter().enumerate() {
            let expected = State::Active { cohort: 0, run, item: item as u16, key: transcript.keys[item] };
            ensure!(self.client.read::<Secret>(id).await?.state == expected, "secret {item} is not active");
        }
        println!("{} secrets are active", self.secrets.len());
        Ok(())
    }
}
