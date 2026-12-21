//! Deploys the `wardens` program to a LEZ v0.4.1 sequencer and takes it through what it can do:
//!
//! 1. wardens put up bonds, and one takes its bond back;
//! 2. a cohort is drawn, with a warden that does not show up if the cohort can do without it;
//! 3. the cohort generates a batch of secrets;
//! 4. a warden is summoned to show that it holds its shares, and does; another does not answer and loses its seat;
//! 5. the cohort computes a value from one secret, releases another to its recipient, and deletes the first;
//! 6. an application's program, `lockbox`, keeps its keys with the wardens: it asks for them, reads them from the
//!    program, and has them released, handed to another key, used for a derived value and deleted, under rules of its own;
//! 7. a dealer cheats one seat in the next batch, which that seat shows: the cohort closes, and its secrets go to another;
//! 8. in the other, a warden gives no part in an event and loses its seat, and one gives a wrong share of a released secret,
//!    which the recipient shows;
//! 9. the closed cohort's secret goes to a new cohort that is drawn as its heir, in a move whose dealers do not deal what
//!    they had, which anyone can show: the heir closes, and the next heir takes the secret;
//! 10. in the heir, a warden leaves, another is drawn for its seat, and the cohort deals the secret anew; a share of the old
//!     batch gets out, and costs the bond of the one that had it, and another warden takes back the bond of a seat it left;
//! 11. a cohort claims a wrong key, which anyone can show;
//! 12. someone puts a secret of the heir together, and shows it: its cohort pays.
//!
//! Along the way it sends messages the program must refuse. It prints what each transaction costs.
//!
//! ```text
//! LEE_WALLET_HOME_DIR=<wallet> wardens-smoke <payer> [<seats> <threshold> <secrets>]
//! ```
//!
//! Bonds are in LEZ's native token. With `TOKEN_BIN` and `HOLDINGS_BIN`, the token and ATA programs of `lez-programs`, they
//! are in a new token of those.
mod app;
mod client;

use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Result};
use app::App;
use client::{now_ms, Client};
use curve25519_dalek::Scalar;
use lee::AccountId;
use lockbox::Command;
use rand::rngs::OsRng;
use wardens_core::anchor::{self, Challenge, Past, Run, Source, Stage};
use wardens_core::bond::Registration;
use wardens_core::cohort::{Cohort, Phase, Standing};
use wardens_core::lifecycle::{leak_question, misuse_question, Leaked};
use wardens_core::message::{Instruction, Message, Outcome};
use wardens_core::pool::{self, Pool, Proof};
use wardens_core::program::{
    Action, Actions, Beacon, Caller, Capacities, Config, Error, Head, Request, Secret, State, MAX_CLOCK_SKEW,
};
use wardens_core::release::{self, Event, Gift, Given};
use wardens_core::store;
use wardens_core::summons::{self, Answer, Summons, SummonsId, MAX_ASKED};
use wardens_core::tokens::Asset;
use wardens_core::transcript::{Dealt, Header, Leaf, Piece, SignedDeal, Transcript};
use wardens_core::{draw, formation};
use wardens_threshold::derive::{Derivation, Part};
use wardens_threshold::release::{open_right_shares, Contribution, Release};
use wardens_threshold::reshare::Reshare;
use wardens_threshold::{
    dkg, possession, share_key, EncryptionSecret, KeyPackage, Params, Point, PublicKeyPackage, Qualified, Recipients,
    Round, Scope, Seat, SecretId,
};

const CHALLENGE_TIME: u64 = 20_000;
/// How long a cohort has to release a secret.
const RELEASE_TIME: u64 = 60_000;
const EVENT_FEE: u128 = 11;
const BEACON_MARGIN: u64 = 1_000;
/// Past the two minutes that a draw waits in any case.
const DRAW_TIME: u64 = 300_000;
const UNBONDING_TIME: u64 = DRAW_TIME + 1;
const ANSWER_TIME: u64 = 15_000;
const SEAT_BOND: u128 = 1_000_000;
const FINE: u128 = 1_000;
const SUMMONS_FEE: u128 = 100;
const RELEASE: Action = Action::Release;
const DERIVE: Action = Action::Derive;
const RETIRE: Action = Action::Retire;
/// Wardens in the pool beyond a cohort's seats.
const SPARE: u16 = 3;

struct Smoke {
    client: Client,
    config: Config,
    payer: AccountId,
    wardens: Vec<(AccountId, EncryptionSecret)>,
    /// The cohort at work, and its wardens in seat order.
    cohort: u64,
    seats: Vec<(AccountId, EncryptionSecret)>,
    secrets: Vec<SecretId>,
    /// Whom they are to be released to.
    recipient: EncryptionSecret,
    beacons: u64,
    /// Of the last run that made secrets.
    transcript: Option<Transcript>,
    /// What the third dealer of the last run generated encrypted for its first secret.
    generated_shares: Option<Vec<wardens_threshold::WireScalar>>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [payer, sizes @ ..] = &args[..] else { bail!("usage: wardens-smoke <payer> [<seats> <threshold> <secrets>]") };
    let sizes = sizes.iter().map(|size| size.parse()).collect::<Result<Vec<u16>, _>>()?;
    let (n, t, batch) = match sizes[..] {
        [] => (6, 3, 2),
        [n, t, batch] => (n, t, batch),
        _ => bail!("give all three sizes or none"),
    };
    let payer: AccountId = payer.trim_start_matches("Public/").parse().map_err(|e| anyhow!("payer: {e:?}"))?;
    let mut client = Client::new(payer).await?;
    client.program = client.deploy("wardens", wardens_methods::WARDENS_ELF).await?;
    let asset = match (std::env::var("TOKEN_BIN"), std::env::var("HOLDINGS_BIN")) {
        (Ok(token), Ok(holdings)) => {
            let asset = client.token(&std::fs::read(token)?, &std::fs::read(holdings)?, SEAT_BOND * 1_000).await?;
            client.fund(&asset, payer, SEAT_BOND * 10).await?;
            asset
        }
        _ => Asset::Native,
    };
    let me = Caller::Account(*payer.value());
    let quorum = n.min(t + 1).max(t);
    let config = Config {
        program: *client.program.value(),
        params: Params::new(n, t).map_err(|e| anyhow!("{e:?}"))?,
        margin: 150,
        asset,
        seat_bond: SEAT_BOND,
        capacity_target: SEAT_BOND / 2,
        draw_time: DRAW_TIME,
        ready_time: u64::from(n) * 3_000,
        ready_quorum: n.min(t + 2),
        fee: 10_000,
        fine: FINE,
        reward: 25,
        leak_reward: 50,
        summons_fee: SUMMONS_FEE,
        answer_time: ANSWER_TIME,
        beacon_source: me,
        beacon_margin: BEACON_MARGIN,
        unbonding_time: UNBONDING_TIME,
        quorum,
        run_time: 600_000,
        challenge_time: CHALLENGE_TIME,
        generation_time: 7_200_000,
        release_time: RELEASE_TIME,
        event_time: 10_000,
        event_fee: EVENT_FEE,
    };
    let wrong = Config { program: [0; 32], ..config.clone() };
    client.refused("a configuration for another program", payer, Instruction::Initialize(wrong)).await?;
    client.send("initialize", payer, Instruction::Initialize(config.clone())).await?;
    let again = client.dry_run(me, &Instruction::Initialize(config.clone())).await;
    ensure!(matches!(again, Err(Error::Exists)), "started twice");

    ensure!(batch >= 2, "it takes two secrets");

    let (wardens, seats, secrets) = (vec![], vec![], vec![]);
    let (cohort, beacons, transcript, recipient) = (0, 0, None, EncryptionSecret::random(&mut OsRng));
    let generated_shares = None;
    let mut smoke = Smoke {
        client,
        config,
        payer,
        wardens,
        cohort,
        seats,
        secrets,
        recipient,
        beacons,
        transcript,
        generated_shares,
    };
    let unbonded = smoke.bonds().await?;
    smoke.register(n + SPARE).await?;
    smoke.form(n > smoke.config.ready_quorum).await?;
    smoke.request(batch).await?;
    let held = smoke.honest().await?;
    smoke.summons(&held.shares).await?;
    smoke.releases(&held).await?;
    smoke.lockbox().await?;
    smoke.request(batch).await?;
    smoke.wrong_share().await?;
    smoke.move_on().await?;
    let held = smoke.honest().await?;
    smoke.failed_releases(&held).await?;
    let closed = (smoke.cohort, smoke.seats.clone(), smoke.transcript.clone().ok_or(anyhow!("no transcript"))?);
    smoke.form(false).await?;
    let held = smoke.hand_over(closed, &held).await?;
    let (left, held) = smoke.repair(&held).await?;
    let repaired = smoke.secrets[0];
    smoke.request(batch).await?;
    smoke.wrong_key().await?;
    smoke.collect(unbonded).await?;
    smoke.take_bond(left).await?;
    smoke.misuse(repaired, &held).await?;
    smoke.check_escrow().await?;
    smoke.client.report();
    Ok(())
}

fn threshold(error: wardens_threshold::Error) -> anyhow::Error {
    anyhow!("{error:?}")
}

async fn wait(ms: u64) {
    tokio::time::sleep(Duration::from_millis(ms)).await;
}

/// What a cohort's wardens know after a run.
struct Generated {
    run: u64,
    round: Round,
    qualified: Qualified,
    transcript: Transcript,
}

/// A move's transcript, and what the cohort at work holds after it.
struct Moved {
    scope: Scope,
    transcript: Transcript,
    held: Held,
}

/// What the wardens hold of a batch of secrets.
struct Held {
    /// By seat, then by secret.
    shares: Vec<Vec<KeyPackage>>,
    publics: Vec<PublicKeyPackage>,
}

impl Smoke {
    /// The pool as the registrations have it.
    async fn pool(&self) -> Result<Pool> {
        let mut pool = Pool::default();
        for (account, _) in &self.wardens {
            let registration: Registration = self.client.read(account.value()).await?;
            if let Some(place) = registration.place {
                pool.set(place.slot, Some(pool::Leaf { warden: *account.value(), stake: place.stake }));
            }
        }
        Ok(pool)
    }

    /// The proof for an account's place in the pool, or for an empty one.
    async fn proof(&self, account: &AccountId) -> Result<Proof> {
        let pool = self.pool().await?;
        let known = self.wardens.iter().any(|(warden, _)| warden == account);
        let place = match known {
            true => self.client.read::<Registration>(account.value()).await?.place,
            false => None,
        };
        let slot = place.map(|place| place.slot).or(pool.vacant()).ok_or(anyhow!("the pool is full"))?;
        Ok(pool.prove(&[slot]).map_err(|e| anyhow!("{e:?}"))?.1.remove(0))
    }

    async fn join(&mut self, account: AccountId, bond: u128) -> Result<()> {
        let key = EncryptionSecret::random(&mut OsRng);
        let possession = share_key::prove(&[&self.config.program, account.value()], &key, &mut OsRng);
        let proof = self.proof(&account).await?;
        let register = Instruction::Register { key: key.public().eighth(), possession, bond, proof };
        self.client.send("register", account, register).await?;
        self.wardens.push((account, key));
        Ok(())
    }

    /// The payer registers as a warden, adds to its bond, and asks for it back. Returns when it did.
    async fn bonds(&mut self) -> Result<u64> {
        let (payer, least) = (self.payer, self.config.least_stake());
        self.join(payer, least).await?;
        ensure!(self.client.escrowed(&self.config.asset).await? == least, "the bond is not in escrow");
        let proof = self.proof(&payer).await?;
        self.client.send("add to the bond", payer, Instruction::AddBond { amount: 500, proof }).await?;
        let (amount, proof) = (least + 500, self.proof(&payer).await?);
        self.client.send("unbond", payer, Instruction::Unbond { amount, proof }).await?;
        ensure!(self.pool().await?.vacant() == Some(0), "still in the pool");
        let early = self.client.dry_run(Caller::Account(*payer.value()), &Instruction::CollectBond).await;
        ensure!(matches!(early, Err(Error::WrongState)), "a bond collected early");
        now_ms()
    }

    async fn collect(&mut self, unbonded: u64) -> Result<()> {
        wait((unbonded + UNBONDING_TIME + client::LAG).saturating_sub(now_ms()?)).await;
        let before = self.client.escrowed(&self.config.asset).await?;
        self.client.send("collect the bond", self.payer, Instruction::CollectBond).await?;
        let paid = before - self.client.escrowed(&self.config.asset).await?;
        ensure!(paid == self.config.least_stake() + 500, "{paid} came back");
        println!("a bond comes back");
        Ok(())
    }

    /// Wardens with bond for three or four seats.
    async fn register(&mut self, count: u16) -> Result<()> {
        for (i, account) in (0..).zip(self.client.accounts(count.into())?) {
            let bond = self.config.least_stake() * (3 + i % 2);
            self.client.fund(&self.config.asset, account, bond).await?;
            self.join(account, bond).await?;
        }
        println!("{count} wardens are in the pool");
        Ok(())
    }

    /// A beacon value whose entropy is younger than anything before.
    async fn beacon(&mut self) -> Result<u64> {
        wait(BEACON_MARGIN + MAX_CLOCK_SKEW + 1).await;
        let post = Instruction::PostBeacon { entropy: rand::random(), made_at: now_ms()? - client::LAG };
        self.client.send("post beacon", self.payer, post).await?;
        self.beacons += 1;
        Ok(self.beacons - 1)
    }

    /// Draws a cohort, which is then the one at work. Its last warden does not show up if `absent`.
    async fn form(&mut self, absent: bool) -> Result<()> {
        let (payer, n) = (self.payer, self.config.params.n());
        let pool = self.pool().await?;
        self.client.send("start a draw", payer, Instruction::StartDraw).await?;
        let beacon = self.beacon().await?;
        let number = self.client.read::<Head>(&()).await?.cohorts;
        let seed = formation::seed(number, &self.client.read::<Beacon>(&beacon).await?.value);
        let proofs = draw::prove(&pool, &seed, n).map_err(|e| anyhow!("{e:?}"))?;
        let mut other = proofs.clone();
        other.swap(0, 1);
        let me = Caller::Account(*payer.value());
        let result = self.client.dry_run(me, &Instruction::PostDraw { beacon, proofs: other }).await;
        ensure!(matches!(result, Err(Error::WrongDraw)), "another draw: {result:?}");
        self.client.send("post the draw", payer, Instruction::PostDraw { beacon, proofs }).await?;

        let cohort: Cohort = self.client.read(&number).await?;
        let known = |account: [u8; 32]| self.wardens.iter().find(|(warden, _)| *warden.value() == account).cloned();
        self.cohort = number;
        self.seats = cohort.seats.iter().filter_map(|warden| known(warden.account)).collect();
        ensure!(self.seats.len() == n, "a warden nobody knows");
        let here = n - usize::from(absent);
        let drawn: Vec<_> = self.seats[..here].iter().map(|(account, _)| *account).collect();
        for warden in drawn {
            self.client.send("say ready", warden, Instruction::Ready { cohort: number, chat: [7; 32] }).await?;
        }
        if absent {
            let Phase::Gathering { since } = cohort.phase else { bail!("{cohort:?}") };
            wait((since + self.config.ready_time + client::LAG).saturating_sub(now_ms()?)).await;
        }
        let mut wardens = Vec::new();
        for (i, (account, _)) in self.seats.iter().enumerate() {
            wardens.push((*account.value(), self.client.read(account.value()).await?, i < here));
        }
        let proofs = formation::proofs(&self.config, &mut self.pool().await?, &wardens);
        let form = Instruction::Form { proofs: proofs.map_err(|e| anyhow!("{e:?}"))? };
        let outcome = self.client.send("form the cohort", payer, form).await?;
        ensure!(outcome == Outcome::Formed(true), "{outcome:?}");
        if absent {
            self.rejoin(self.seats[n - 1].0).await?;
        }
        println!("cohort {number} has formed");
        Ok(())
    }

    async fn rejoin(&mut self, account: AccountId) -> Result<()> {
        ensure!(self.client.read::<Registration>(account.value()).await?.away, "a warden that was away is in the pool");
        let proof = self.proof(&account).await?;
        self.client.send("rejoin", account, Instruction::Rejoin { proof }).await?;
        Ok(())
    }

    /// Requests `batch` secrets, which go to the cohort at work.
    async fn request(&mut self, batch: u16) -> Result<()> {
        let recipient = self.recipient.public().eighth();
        self.secrets.clear();
        for i in 0..batch {
            let mut context = [0; 32];
            context[..2].copy_from_slice(&i.to_le_bytes());
            context[2..10].copy_from_slice(&self.cohort.to_le_bytes());
            let payer = *self.payer.value();
            let capacities = self.client.read::<Capacities>(&()).await?.digest();
            // Whoever asks raises the events.
            let (actions, raiser) = (Actions::of(&[RELEASE, DERIVE, RETIRE]), None);
            let request = Request { actions, raiser, recipient, value: 1_000, context, payer, capacities };
            let outcome = self.client.send("request a secret", self.payer, Instruction::RequestSecret(request)).await?;
            let Outcome::Id(id) = outcome else { bail!("{outcome:?}") };
            self.secrets.push(id);
        }
        self.assign().await
    }

    async fn assign(&mut self) -> Result<()> {
        let beacon = self.beacon().await?;
        for secret in self.secrets.clone() {
            let assign = Instruction::Assign { secret, beacon };
            let outcome = self.client.send("assign a secret", self.payer, assign).await?;
            ensure!(outcome == Outcome::Assigned(Some(self.cohort)), "not assigned: {outcome:?}");
        }
        Ok(())
    }

    /// Starts a run and generates the batch, off chain, with something done to the deals before anyone looks.
    async fn generate(&mut self, tamper: impl Fn(&mut Vec<wardens_threshold::Deal>)) -> Result<Generated> {
        let start = Instruction::StartRun { cohort: self.cohort, secrets: self.secrets.clone() };
        let Outcome::Number(run) = self.client.send("start run", self.seats[0].0, start).await? else {
            bail!("no run number")
        };
        let keys = self.seats.iter().map(|(_, key)| key.public()).collect();
        let recipients = Recipients::new(self.config.params, keys).map_err(threshold)?;
        let scope = anchor::scope(&self.config, self.cohort, run, None);
        let round = Round::new(scope, self.secrets.clone(), recipients).map_err(threshold)?;
        let deal = |seat| dkg::deal(&round, seat, &mut OsRng).map_err(threshold);
        let mut deals = self.config.params.seats().map(deal).collect::<Result<Vec<_>>>()?;
        tamper(&mut deals);
        let qualified = dkg::qualify(&round, &deals, &[]).map_err(threshold)?;
        self.generated_shares = deals.get(2).map(|deal| deal.secrets[0].shares.clone());
        let sign = |deal: wardens_threshold::Deal| {
            let key = &self.seats[usize::from(deal.dealer) - 1].1;
            SignedDeal::new(&scope, &self.secrets, deal, key, &mut OsRng)
        };
        let signed = deals.into_iter().map(sign).collect::<Option<Vec<_>>>().ok_or(anyhow!("not a DKG's deals"))?;
        let transcript = Transcript::new(self.config.params, self.secrets.len(), &qualified, &signed);
        let transcript = transcript.ok_or(anyhow!("deals"))?;
        Ok(Generated { run, round, qualified, transcript })
    }

    /// The first seats that are still there accept. Returns them.
    async fn accept(&mut self, run: u64, transcript: &Transcript) -> Result<Vec<Seat>> {
        let cohort: Cohort = self.client.read(&self.cohort).await?;
        let seated = (1..).zip(&cohort.seats).filter(|(_, warden)| warden.standing == Standing::Seated);
        let seats: Vec<Seat> = seated.map(|(seat, _)| seat).take(self.config.quorum.into()).collect();
        for &seat in &seats {
            let accept = Instruction::Accept { cohort: self.cohort, run, anchor: transcript.anchor() };
            self.client.send("accept anchor", self.seats[usize::from(seat) - 1].0, accept).await?;
        }
        Ok(seats)
    }

    fn find_fault(&self, run: u64, transcript: &Transcript) -> Result<Option<Challenge>> {
        let scope = anchor::scope(&self.config, self.cohort, run, None);
        let share_keys: Vec<_> = self.seats.iter().map(|(_, key)| *key.public().as_bytes()).collect();
        let keys = (share_keys.clone(), share_keys);
        anchor::find_fault(&scope, &self.secrets, &keys, &transcript.anchor(), transcript, None, None)
            .map_err(|e| anyhow!("{e:?}"))
    }

    async fn wrong_key(&mut self) -> Result<()> {
        let Generated { run, mut transcript, .. } = self.generate(|_| ()).await?;
        transcript.keys[0] = *EncryptionSecret::random(&mut OsRng).public().as_bytes();
        let accepted = self.accept(run, &transcript).await?;
        let challenge = self.find_fault(run, &transcript)?.ok_or(anyhow!("the wrong key goes unnoticed"))?;
        ensure!(matches!(challenge, Challenge::Key { .. }), "another fault: {challenge:?}");
        let challenge = Instruction::Challenge { cohort: self.cohort, run, challenge };
        let outcome = self.client.send("challenge: wrong `P`", self.payer, challenge).await?;
        ensure!(outcome == Outcome::Guilty(accepted), "{outcome:?}");
        println!("a wrong key is shown");
        Ok(())
    }

    async fn wrong_share(&mut self) -> Result<()> {
        let n = self.config.params.n();
        // Seat 2 lost its seat, and seat `n` may have been away at first but is there now.
        let Generated { run, round, transcript, .. } =
            self.generate(|deals| deals[2].secrets[0].shares[n - 1].0 += Scalar::ONE).await?;
        ensure!(self.find_fault(run, &transcript)?.is_none(), "only the seat can see it");
        self.accept(run, &transcript).await?;
        let piece = |leaf| transcript.piece(leaf).ok_or(anyhow!("no such leaf"));
        let (header, dealt) = (piece(Leaf::Header(2))?, piece(Leaf::Dealt(0, 2))?);
        let key = borsh::from_slice::<wardens_core::transcript::Header>(&header.contents)?.key;
        let key = wardens_threshold::Point::from_bytes(key).ok_or(anyhow!("ephemeral key"))?;
        let seat = n as Seat;
        let opening = wardens_threshold::evidence::open(&round, 3, key, seat, &self.seats[n - 1].1, &mut OsRng)
            .ok_or(anyhow!("not the seat's key"))?;
        let shares = self.generated_shares.take().ok_or(anyhow!("no deals"))?;
        let challenge = Challenge::Share { secret: 0, dealer: 2, seat, header, dealt, shares, opening };
        let challenge = Instruction::Challenge { cohort: self.cohort, run, challenge };
        let outcome = self.client.send("challenge: wrong encrypted share", self.seats[n - 1].0, challenge).await?;
        ensure!(outcome == Outcome::Guilty(vec![3]), "{outcome:?}");
        let cohort: Cohort = self.client.read(&self.cohort).await?;
        ensure!(cohort.phase == Phase::Closed && cohort.seats[2].bond == cohort.held, "{:?}", cohort.seats[2]);
        println!("a wrong share is shown, and its dealer pays");
        Ok(())
    }

    /// The closed cohort's secrets go to a new one.
    async fn move_on(&mut self) -> Result<()> {
        for secret in self.secrets.clone() {
            self.client.send("take a secret back", self.payer, Instruction::Reassign { secret }).await?;
        }
        self.form(false).await?;
        // They wait for a cohort that was there when they were taken back, and there was none.
        let beacon = self.beacons - 1;
        for secret in self.secrets.clone() {
            let assign = Instruction::Assign { secret, beacon };
            let outcome = self.client.send("find no cohort", self.payer, assign).await?;
            ensure!(outcome == Outcome::Assigned(None), "{outcome:?}");
        }
        self.assign().await
    }

    /// A run that makes the secrets. Returns what the wardens hold then.
    async fn honest(&mut self) -> Result<Held> {
        let Generated { run, round, qualified, transcript } = self.generate(|_| ()).await?;
        ensure!(self.find_fault(run, &transcript)?.is_none(), "an honest transcript has a fault");
        let cohort = self.cohort;
        let accept = Instruction::Accept { cohort, run, anchor: transcript.anchor() };
        let (payer, first) = (self.payer, self.seats[0].0);
        self.client.unsigned("an acceptance the warden did not sign", payer, first, accept.clone()).await?;
        let key = store::key::<Run>(&(cohort, run));
        self.client.forged("an acceptance on a forged record", first, accept, &key).await?;
        self.accept(run, &transcript).await?;

        let key = store::key::<Secret>(&self.secrets[0]);
        let held = self.client.fetch(&key).await?;
        let write = Message::Apply { key: key.clone(), expect: held, write: Some(vec![]) };
        self.client.direct("a write that does not come from the root", payer, &key, write).await?;

        let activate = Instruction::Activate { cohort, run };
        let early = self.client.dry_run(Caller::Account(*payer.value()), &activate).await;
        ensure!(matches!(early, Err(Error::WrongState)), "active before the challenges are over");
        let stage = self.client.read::<Run>(&(cohort, run)).await?.stage;
        let Stage::Anchored { since, .. } = stage else { bail!("no anchor") };
        wait((since + CHALLENGE_TIME + client::LAG).saturating_sub(now_ms()?)).await;
        self.client.send("activate", payer, activate).await?;
        for (item, id) in self.secrets.iter().enumerate() {
            let expected = State::Active { cohort, run, item: item as u16, key: transcript.keys[item] };
            ensure!(self.client.read::<Secret>(id).await?.state == expected, "secret {item} is not active");
        }
        println!("{} secrets are active", self.secrets.len());

        let publics = dkg::public_packages(&round, &qualified).map_err(|e| anyhow!("{e:?}"))?;
        let mut shares = Vec::new();
        for (seat, (_, key)) in (1..).zip(&self.seats) {
            let packages = dkg::key_packages(&round, &qualified, &publics, seat, key, &mut OsRng);
            shares.push(packages.map_err(|e| anyhow!("{e:?}"))?.map_err(|e| anyhow!("{e:?}"))?);
        }
        self.transcript = Some(transcript);
        Ok(Held { shares, publics })
    }

    /// Raises an event of secret `item`. Returns its number, its record, and what its messages are bound to.
    async fn raise(&mut self, item: usize, action: Action, point: Option<Point>) -> Result<(u64, Event, Scope)> {
        let (secret, payer) = (self.secrets[item], *self.payer.value());
        let raise = Instruction::RaiseEvent { secret, action, point: point.map(|point| point.eighth()), payer };
        let what = match action {
            RELEASE => "raise a release",
            DERIVE => "raise a derivation",
            _ => "retire a secret",
        };
        let outcome = self.client.send(what, self.payer, raise).await?;
        let Outcome::Number(number) = outcome else { bail!("{outcome:?}") };
        let event: Event = self.client.read(&number).await?;
        let scope = release::scope(&self.config, number, &event);
        Ok((number, event, scope))
    }

    /// The piece of the transcript with a seat's `Y_i`.
    fn share_piece(&self, item: usize, seat: Seat) -> Result<Piece> {
        let transcript = self.transcript.as_ref().ok_or(anyhow!("no transcript"))?;
        transcript.piece(Leaf::Share(item as u16, seat)).ok_or(anyhow!("no such leaf"))
    }

    async fn is_over(&self, item: usize) -> Result<bool> {
        Ok(matches!(self.client.read::<Secret>(&self.secrets[item]).await?.state, State::Over { .. }))
    }

    async fn complete(&mut self, event: u64, seats: Vec<Seat>) -> Result<()> {
        self.client.send("complete an event", self.payer, Instruction::Complete { event, seats }).await?;
        Ok(())
    }

    /// Gives the shares of `seats` for a release of secret `item`, with one added to that of seat `wrong`.
    async fn give_shares(
        &mut self,
        held: &Held,
        item: usize,
        (event, scope): (u64, Scope),
        seats: &[Seat],
        wrong: Option<Seat>,
        recipient: Point,
    ) -> Result<Vec<Contribution>> {
        let release = Release::new(scope, self.secrets[item], &held.publics[item], recipient).map_err(threshold)?;
        let mut given = Vec::new();
        for &seat in seats {
            let index = usize::from(seat) - 1;
            let mut share = release.contribute(&held.shares[index][item], &mut OsRng).map_err(threshold)?;
            if wrong == Some(seat) {
                share.share.0 += Scalar::ONE;
            }
            let give = Instruction::Give { event, given: Given::Share(share), share: None };
            self.client.send("give a share", self.seats[index].0, give).await?;
            given.push(share);
        }
        Ok(given)
    }

    /// When the last of `seats` gave, the time to show a wrong share starts. Waits until it is over.
    async fn wait_for_complaints(&self, event: u64, seats: &[Seat]) -> Result<()> {
        let mut last = 0;
        for &seat in seats {
            last = last.max(self.client.read::<Gift>(&(event, seat)).await?.at);
        }
        wait((last + CHALLENGE_TIME + client::LAG).saturating_sub(now_ms()?)).await;
        Ok(())
    }

    /// The cohort computes a value from secret 1, releases secret 0, and deletes secret 1.
    async fn releases(&mut self, held: &Held) -> Result<()> {
        // Seat 2 lost its seat, and can still give its part.
        let seats: Vec<Seat> = self.config.params.seats().take(self.config.params.t()).collect();
        let me = Caller::Account(*self.payer.value());
        let base = EncryptionSecret::random(&mut OsRng).public();
        let (event, _, scope) = self.raise(1, DERIVE, Some(base)).await?;
        let derivation = Derivation::new(scope, self.secrets[1], &held.publics[1], base).map_err(threshold)?;
        for &seat in &seats {
            let index = usize::from(seat) - 1;
            let part = derivation.part(&held.shares[index][1], &mut OsRng).map_err(threshold)?;
            let share = Some(self.share_piece(1, seat)?);
            let account = self.seats[index].0;
            let wrong = Given::Part(Part { value: base, ..part });
            let wrong = Instruction::Give { event, given: wrong, share: share.clone() };
            let wrong = self.client.dry_run(Caller::Account(*account.value()), &wrong).await;
            ensure!(matches!(wrong, Err(Error::Invalid)), "a wrong part: {wrong:?}");
            let give = Instruction::Give { event, given: Given::Part(part), share };
            self.client.send("give a part of a derived value", account, give).await?;
        }
        self.complete(event, seats.clone()).await?;
        ensure!(!self.is_over(1).await?, "a secret is over once a value is derived");

        let (event, _, scope) = self.raise(0, RELEASE, None).await?;
        let given = self.give_shares(held, 0, (event, scope), &seats, None, self.recipient.public()).await?;
        let complete = Instruction::Complete { event, seats: seats.clone() };
        let early = self.client.dry_run(me, &complete).await;
        ensure!(matches!(early, Err(Error::WrongState)), "a release is complete before its recipient can complain");
        let State::Active { key, .. } = self.client.read::<Secret>(&self.secrets[0]).await?.state else {
            bail!("not active")
        };
        let key = Point::from_bytes(key).ok_or(anyhow!("a wrong key"))?;
        let found = open_right_shares(&scope, &self.secrets[0], &key, seats.len(), &given, &self.recipient);
        ensure!(matches!(found, Ok(Some(_))), "the recipient has no secret");
        self.wait_for_complaints(event, &seats).await?;
        self.complete(event, seats).await?;
        ensure!(self.is_over(0).await?, "a released secret is not over");
        let retire = Instruction::RaiseEvent {
            secret: self.secrets[0],
            action: RETIRE,
            point: None,
            payer: *self.payer.value(),
        };
        let late = self.client.dry_run(me, &retire).await;
        ensure!(matches!(late, Err(Error::WrongState)), "an event of a secret that is over: {late:?}");

        self.raise(1, RETIRE, None).await?;
        ensure!(self.is_over(1).await?, "a retired secret is not over");
        println!("a value is derived, a secret is released, and one is retired");
        Ok(())
    }

    /// The `lockbox` program, an application, opens three boxes, whose keys the cohort makes. Box 0 is released to its
    /// recipient once a referee says it is due, box 2 is handed to another key, and box 1 gives a tag and is cancelled.
    /// Wardens know nothing of those rules: each step is the lockbox's call.
    async fn lockbox(&mut self) -> Result<()> {
        let app = App::deploy(&mut self.client, wardens_methods::LOCKBOX_ELF).await?;
        let (lockbox, payer) = (app.caller(), *self.payer.value());
        let recipient = self.recipient.public().eighth();
        let opened = app.open(&mut self.client, 0, recipient, self.payer, &[]).await?;
        ensure!(opened.is_none(), "a box the owner did not sign");
        println!("refused, as it must be: open a box the owner did not sign");
        self.secrets.clear();
        for number in 0..3 {
            let secret = app.open(&mut self.client, number, recipient, self.payer, &[app.owner]).await?;
            let secret = secret.ok_or(anyhow!("open a box: reverted"))?;
            let held: Secret = self.client.read(&secret).await?;
            ensure!(held.requester == lockbox && held.raiser == lockbox, "{held:?}");
            self.secrets.push(secret);
        }
        let other = Instruction::RaiseEvent { secret: self.secrets[0], action: RELEASE, point: None, payer };
        let other = self.client.dry_run(Caller::Account(payer), &other).await;
        ensure!(matches!(other, Err(Error::Forbidden)), "an event raised by another than the lockbox: {other:?}");
        self.assign().await?;
        let held = self.honest().await?;
        let mut keys = Vec::new();
        for number in 0..3 {
            let key = app.learn(&mut self.client, number).await?;
            keys.push(Point::from_bytes(key).ok_or(anyhow!("a wrong key"))?);
        }

        let seats: Vec<Seat> = self.config.params.seats().take(self.config.params.t()).collect();
        // Box 1: its owner asks for a tag, and the cohort computes it.
        let base = EncryptionSecret::random(&mut OsRng).public();
        let tag = |call| Command::Tag { number: 1, point: base.eighth(), payer, call };
        let raise =
            Instruction::RaiseEvent { secret: self.secrets[1], action: DERIVE, point: Some(base.eighth()), payer };
        let refused = app.raise(&mut self.client, "ask for a tag", &[app.referee], raise.clone(), tag).await?;
        ensure!(refused.is_none(), "a tag that the owner did not ask for");
        println!("refused, as it must be: a tag that the owner did not ask for");
        let event = app.raise(&mut self.client, "ask for a tag", &[app.owner], raise, tag).await?;
        let event = event.ok_or(anyhow!("ask for a tag: reverted"))?;
        let derivation = Derivation::new(self.scope(event).await?, self.secrets[1], &held.publics[1], base);
        let derivation = derivation.map_err(threshold)?;
        let mut parts = Vec::new();
        for &seat in &seats {
            let index = usize::from(seat) - 1;
            let part = derivation.part(&held.shares[index][1], &mut OsRng).map_err(threshold)?;
            let give = Instruction::Give { event, given: Given::Part(part), share: Some(self.share_piece(1, seat)?) };
            self.client.send("give a part of a derived value", self.seats[index].0, give).await?;
            parts.push(part);
        }
        self.complete(event, seats.clone()).await?;
        let (value, faults) = derivation.combine(&parts).map_err(threshold)?;
        ensure!(faults.is_empty() && value != keys[1], "{faults:?}");

        // Box 0: not before the referee says so.
        let release = Instruction::RaiseEvent { secret: self.secrets[0], action: RELEASE, point: None, payer };
        let open = |call| Command::Release { number: 0, payer, call };
        let early = app.raise(&mut self.client, "release a box", &[], release.clone(), open).await?;
        ensure!(early.is_none(), "a box released before it is due");
        println!("refused, as it must be: release a box that is not due");
        ensure!(!app.due(&mut self.client, 0, app.owner).await?, "a box said to be due by its owner");
        println!("refused, as it must be: a box said to be due by its owner");
        ensure!(app.due(&mut self.client, 0, app.referee).await?, "say a box is due: reverted");
        let released = app.raise(&mut self.client, "release a box", &[], release, open).await?;
        let released = released.ok_or(anyhow!("release a box: reverted"))?;
        let scope = self.scope(released).await?;
        let given = self.give_shares(&held, 0, (released, scope), &seats, None, self.recipient.public()).await?;
        let opened = open_right_shares(&scope, &self.secrets[0], &keys[0], seats.len(), &given, &self.recipient);
        ensure!(matches!(opened, Ok(Some(_))), "the recipient cannot open box 0");

        // Box 2: the referee hands it to another key.
        let heir = EncryptionSecret::random(&mut OsRng);
        let hand = |call| Command::Hand { number: 2, to: heir.public().eighth(), payer, call };
        let point = Some(heir.public().eighth());
        let named = Instruction::RaiseEvent { secret: self.secrets[2], action: Action::ReleaseToNamed, point, payer };
        let handed = app.raise(&mut self.client, "hand a box to another key", &[app.referee], named, hand).await?;
        let handed = handed.ok_or(anyhow!("hand a box to another key: reverted"))?;
        let scope = self.scope(handed).await?;
        let given = self.give_shares(&held, 2, (handed, scope), &seats, None, heir.public()).await?;
        let opened = open_right_shares(&scope, &self.secrets[2], &keys[2], seats.len(), &given, &heir);
        ensure!(matches!(opened, Ok(Some(_))), "the other key cannot open box 2");
        self.wait_for_complaints(released, &seats).await?;
        self.wait_for_complaints(handed, &seats).await?;
        self.complete(released, seats.clone()).await?;
        self.complete(handed, seats).await?;
        ensure!(self.is_over(0).await? && self.is_over(2).await?, "a box that was opened is not over");

        // Box 1: its owner cancels it.
        let cancel = |call| Command::Cancel { number: 1, payer, call };
        let retire = Instruction::RaiseEvent { secret: self.secrets[1], action: RETIRE, point: None, payer };
        let done = app.raise(&mut self.client, "cancel a box", &[app.owner], retire, cancel).await?;
        ensure!(done.is_some() && self.is_over(1).await?, "a cancelled box is not over");
        println!("an application kept three keys with the wardens, under rules of its own");
        Ok(())
    }

    async fn scope(&self, event: u64) -> Result<Scope> {
        Ok(release::scope(&self.config, event, &self.client.read::<Event>(&event).await?))
    }

    /// Seat 2 gives no part in an event, and seat 3 a wrong share.    /// Seat 2 gives no part in an event, and seat 3 a wrong share.
    async fn failed_releases(&mut self, held: &Held) -> Result<()> {
        let payer = self.payer;
        let base = EncryptionSecret::random(&mut OsRng).public();
        let (event, record, _) = self.raise(0, DERIVE, Some(base)).await?;
        wait((record.due + client::LAG).saturating_sub(now_ms()?)).await;
        let silent = self.seats[1].0;
        let miss = Instruction::Miss { event, seat: 2, proof: self.proof(&silent).await? };
        self.client.send("lose a seat for a missing part", payer, miss).await?;
        let standing = self.client.read::<Cohort>(&self.cohort).await?.seats[1].standing;
        ensure!(standing == Standing::Lost, "{standing:?}");
        self.rejoin(silent).await?;

        let (event, _, scope) = self.raise(1, RELEASE, None).await?;
        let all: Vec<Seat> = self.config.params.seats().filter(|&seat| seat != 2).collect();
        let seats = &all[..self.config.params.t() + 1];
        let given = self.give_shares(held, 1, (event, scope), seats, Some(3), self.recipient.public()).await?;
        let release =
            Release::new(scope, self.secrets[1], &held.publics[1], self.recipient.public()).map_err(threshold)?;
        let opened = release.open_bundle(&given, &self.recipient, &mut OsRng).map_err(threshold)?;
        ensure!(opened.secret.is_some() && opened.faults.is_empty(), "the other shares do not open the secret");
        let [(3, opening)] = opened.complaints[..] else { bail!("{} complaints", opened.complaints.len()) };
        let complain = Instruction::Complain { event, seat: 3, share: self.share_piece(1, 3)?, opening };
        self.client.send("show a wrong share of a release", payer, complain).await?;
        let cohort: Cohort = self.client.read(&self.cohort).await?;
        ensure!(cohort.phase == Phase::Closed && cohort.seats[2].standing == Standing::Excluded, "{cohort:?}");
        let good: Vec<Seat> = seats.iter().copied().filter(|&seat| seat != 3).collect();
        self.wait_for_complaints(event, &good).await?;
        self.complete(event, good).await?;
        ensure!(self.is_over(1).await?, "a released secret is not over");
        println!("a warden gives nothing and loses its seat, another's wrong share is shown, and the release goes on");
        Ok(())
    }

    /// Seat 1 answers a summons and seat 2 does not. `held` is what each seat holds.
    async fn summons(&mut self, held: &[Vec<KeyPackage>]) -> Result<()> {
        let (payer, cohort) = (self.payer, self.cohort);
        let asked = self.secrets.len().min(MAX_ASKED);
        let secrets = self.secrets[..asked].to_vec();
        let id = |seat| SummonsId { cohort, seat, by: *payer.value() };
        let summon = Instruction::Summon { cohort, seat: 1, secrets: secrets.clone() };
        self.client.send("summon a warden", payer, summon).await?;
        let since = self.client.read::<Summons>(&id(1)).await?.since;
        let question = summons::question(&self.config, &id(1), since);
        let answer = |seat: Seat| {
            let shares: Vec<_> = secrets.iter().copied().zip(&held[usize::from(seat) - 1]).collect();
            let proof = possession::prove(&question, &shares, &mut OsRng);
            let shares = (0..asked).map(|item| self.share_piece(item, 1)).collect::<Result<_>>()?;
            anyhow::Ok(Instruction::Answer { summons: id(1), answer: Some(Answer { shares, proof }) })
        };
        let (wrong, answer) = (answer(2)?, answer(1)?);
        let first = self.seats[0].0;
        let wrong = self.client.dry_run(Caller::Account(*first.value()), &wrong).await;
        ensure!(matches!(wrong, Err(Error::Invalid)), "an answer with another seat's shares: {wrong:?}");
        self.client.send("answer a summons", first, answer).await?;

        let summon = Instruction::Summon { cohort, seat: 2, secrets: vec![] };
        self.client.send("summon a warden", payer, summon).await?;
        let (silent, since) = (self.seats[1].0, self.client.read::<Summons>(&id(2)).await?.since);
        let lose = Instruction::LoseSeat { summons: id(2), proof: self.proof(&silent).await? };
        let early = self.client.dry_run(Caller::Account(*payer.value()), &lose).await;
        ensure!(matches!(early, Err(Error::WrongState)), "a seat lost early");
        wait((since + ANSWER_TIME + client::LAG).saturating_sub(now_ms()?)).await;
        self.client.send("lose a seat", payer, lose).await?;
        let record: Cohort = self.client.read(&cohort).await?;
        let standing: Vec<_> = record.seats[..2].iter().map(|warden| warden.standing).collect();
        ensure!(standing == [Standing::Seated, Standing::Lost] && record.phase == Phase::Open, "{record:?}");
        self.rejoin(silent).await?;
        println!("a warden answers and keeps its seat, another does not and loses it");
        Ok(())
    }

    /// The keys of those who had a cohort's seats at a run, by seat, of the wardens that this harness made.
    async fn holders(&self, cohort: u64, run: u64) -> Result<Vec<EncryptionSecret>> {
        let record: Cohort = self.client.read(&cohort).await?;
        let mut keys = Vec::new();
        for seat in 1..=record.seats.len() as Seat {
            let account = record.holder(seat, run).map_err(|e| anyhow!("{e:?}"))?.account;
            let known = self.wardens.iter().find(|(warden, _)| *warden.value() == account);
            keys.push(known.ok_or(anyhow!("a warden nobody knows"))?.1.clone());
        }
        Ok(keys)
    }

    /// A seat of cohort `source` starts a move of `secrets` to the cohort at work, which `dealers` will deal.
    async fn start_move(
        &mut self,
        source: u64,
        starter: AccountId,
        secrets: &[SecretId],
        dealers: &[Seat],
    ) -> Result<(u64, Source)> {
        let (cohort, secrets, dealers) = (self.cohort, secrets.to_vec(), dealers.to_vec());
        let start = Instruction::StartMove { cohort, source, secrets, dealers };
        let Outcome::Number(run) = self.client.send("start a move", starter, start).await? else { bail!("no run") };
        let record: Run = self.client.read(&(cohort, run)).await?;
        Ok((run, record.source.ok_or(anyhow!("a move from nowhere"))?))
    }

    /// The move's deals, as its dealers make them from what they hold, and what the cohort at work holds then.
    /// `dealt_by` are the wardens of the source's seats.
    async fn deal_move(
        &self,
        run: u64,
        source: &Source,
        secrets: &[SecretId],
        dealt_by: &[(AccountId, EncryptionSecret)],
        held: &Held,
    ) -> Result<Moved> {
        let receivers = self.holders(self.cohort, run).await?;
        let keys = receivers.iter().map(|key| key.public()).collect();
        let recipients = Recipients::new(self.config.params, keys).map_err(threshold)?;
        let scope = anchor::scope(&self.config, self.cohort, run, Some(source));
        let round = Round::new(scope, secrets.to_vec(), recipients).map_err(threshold)?;
        let reshare = Reshare::new(&round, &held.publics, source.dealers.clone()).map_err(threshold)?;
        let mut signed = Vec::new();
        for &dealer in &source.dealers {
            let deal = reshare.deal(&held.shares[usize::from(dealer) - 1], &mut OsRng).map_err(threshold)?;
            let key = &dealt_by[usize::from(dealer) - 1].1;
            signed.push(SignedDeal::new(&scope, secrets, deal, key, &mut OsRng).ok_or(anyhow!("not signed"))?);
        }
        let plain: Vec<_> = signed.iter().map(|signed| signed.deal.clone()).collect();
        let qualified = reshare.qualify(&plain, &[]).map_err(threshold)?;
        let transcript = Transcript::new(self.config.params, secrets.len(), &qualified, &signed);
        let transcript = transcript.ok_or(anyhow!("not the move's deals"))?;
        let publics = reshare.public_packages(&qualified).map_err(threshold)?;
        let mut shares = Vec::new();
        for (seat, key) in (1..).zip(&receivers) {
            let packages = reshare.key_packages(&qualified, &publics, seat, key, &mut OsRng).map_err(threshold)?;
            shares.push(packages.map_err(|e| anyhow!("{e:?}"))?);
        }
        Ok(Moved { scope, transcript, held: Held { shares, publics } })
    }

    /// What anyone finds wrong with a move's transcript. `before` is that of the run the secrets come from.
    async fn move_fault(
        &self,
        run: u64,
        source: &Source,
        transcript: &Transcript,
        before: &Transcript,
    ) -> Result<Option<Challenge>> {
        let holder: Cohort = self.client.read(&self.cohort).await?;
        let other: Option<Cohort> = match source.cohort == self.cohort {
            true => None,
            false => Some(self.client.read(&source.cohort).await?),
        };
        let keys = anchor::share_keys(run, &holder, other.as_ref()).map_err(|e| anyhow!("{e:?}"))?;
        let record: Run = self.client.read(&(self.cohort, run)).await?;
        let scope = anchor::scope(&self.config, self.cohort, run, Some(source));
        let transcripts = std::collections::BTreeMap::from([(source.places[0].0, before)]);
        let past = Past { source, transcripts: &transcripts };
        let found =
            anchor::find_fault(&scope, &record.secrets, &keys, &transcript.anchor(), transcript, Some(&past), None);
        found.map_err(|e| anyhow!("{e:?}"))
    }

    /// Accepts a move's transcript and activates it once nobody could show anything wrong.
    async fn finish_move(&mut self, run: u64, transcript: &Transcript) -> Result<()> {
        self.accept(run, transcript).await?;
        let Stage::Anchored { since, .. } = self.client.read::<Run>(&(self.cohort, run)).await?.stage else {
            bail!("no anchor")
        };
        wait((since + CHALLENGE_TIME + client::LAG).saturating_sub(now_ms()?)).await;
        self.client.send("activate a move", self.payer, Instruction::Activate { cohort: self.cohort, run }).await?;
        for (item, id) in self.secrets.iter().enumerate() {
            let expected = State::Active { cohort: self.cohort, run, item: item as u16, key: transcript.keys[item] };
            ensure!(self.client.read::<Secret>(id).await?.state == expected, "secret {item} did not move");
        }
        Ok(())
    }

    /// Seats of a cohort that still have their wardens.
    async fn seated(&self, cohort: u64) -> Result<Vec<Seat>> {
        let record: Cohort = self.client.read(&cohort).await?;
        Ok((1..)
            .zip(&record.seats)
            .filter(|(_, warden)| warden.standing == Standing::Seated)
            .map(|(seat, _)| seat)
            .collect())
    }

    /// The closed cohort waits for an heir, which is the cohort at work, and the secret that it still holds goes there:
    /// first in a move whose first two dealers do not deal their shares, then in one that stands. A share of the old batch
    /// gets out after. `closed` is the cohort with its wardens and transcript, and `held` what they hold.
    async fn hand_over(
        &mut self,
        (source, old_seats, before): (u64, Vec<(AccountId, EncryptionSecret)>, Transcript),
        held: &Held,
    ) -> Result<Held> {
        let (payer, t) = (self.payer, self.config.params.t());
        self.client
            .send("have a closed cohort wait for an heir", payer, Instruction::Succeed { cohort: source })
            .await?;
        let beacon = self.beacon().await?;
        let found = self.client.send("find an heir", payer, Instruction::FindHeir { cohort: source, beacon }).await?;
        ensure!(found == Outcome::Assigned(Some(self.cohort)), "{found:?}");
        // All that it still holds: one was released.
        let mut items = Vec::new();
        for (item, id) in self.secrets.iter().enumerate() {
            if matches!(self.client.read::<Secret>(id).await?.state, State::Active { cohort, .. } if cohort == source) {
                items.push(item);
            }
        }
        ensure!(items.first() == Some(&0), "secret 0 is not there to move");
        let secrets: Vec<_> = items.iter().map(|&item| self.secrets[item]).collect();
        let shares =
            held.shares.iter().map(|shares| items.iter().map(|&item| shares[item].clone()).collect()).collect();
        let moving = Held { shares, publics: items.iter().map(|&item| held.publics[item].clone()).collect() };

        // They swap their first commitments, and sign that: the key is the same, and neither dealt its share.
        let dealers = self.seated(source).await?[..t].to_vec();
        let starter = old_seats[usize::from(dealers[0]) - 1].0;
        let (run, from) = self.start_move(source, starter, &secrets, &dealers).await?;
        let Moved { scope, mut transcript, .. } = self.deal_move(run, &from, &secrets, &old_seats, &moving).await?;
        let first = transcript.dealers.len();
        let dealt = |transcript: &Transcript, i: usize| borsh::from_slice::<Dealt>(&transcript.pieces[first + i]);
        let (mut one, mut two) = (dealt(&transcript, 0)?, dealt(&transcript, 1)?);
        std::mem::swap(&mut one.commitments[0], &mut two.commitments[0]);
        for (i, dealt) in [(0, &mut one), (1, &mut two)] {
            let header: Header = borsh::from_slice(&transcript.pieces[i])?;
            let message = wardens_core::transcript::signed(&scope, header.dealer, &secrets[0], &header.key, dealt);
            dealt.signature = share_key::sign(&message, &old_seats[usize::from(header.dealer) - 1].1, &mut OsRng);
            transcript.pieces[first + i] = borsh::to_vec(dealt)?;
        }
        let accepted = self.accept(run, &transcript).await?;
        let fault = self.move_fault(run, &from, &transcript, &before).await?;
        let fault = fault.ok_or(anyhow!("a dealer that dealt something else goes unnoticed"))?;
        ensure!(matches!(fault, Challenge::Moved { .. }), "another fault: {fault:?}");
        let challenge = Instruction::Challenge { cohort: self.cohort, run, challenge: fault };
        let outcome = self.client.send("challenge: a dealer that did not deal its share", payer, challenge).await?;
        // Who accepted it answers for it, and the heir closes.
        ensure!(outcome == Outcome::Guilty(accepted), "{outcome:?}");
        let phase = self.client.read::<Cohort>(&self.cohort).await?.phase;
        ensure!(phase == Phase::Closed, "{phase:?}");
        println!("a move whose dealers did not deal their shares is shown, and the heir that accepted it closes");

        // The next heir. The closed one's room does not count any more, so there is call for another cohort.
        let retire = Instruction::RetireCohort { cohort: self.cohort };
        self.client.send("take a closed cohort off the list", payer, retire).await?;
        // Three cohorts have most of the pool's bonds, and the heir's lost theirs.
        self.register(self.config.params.n() as u16).await?;
        self.form(false).await?;
        self.client
            .send("have a closed cohort wait for an heir", payer, Instruction::Succeed { cohort: source })
            .await?;
        let beacon = self.beacon().await?;
        let found = self.client.send("find an heir", payer, Instruction::FindHeir { cohort: source, beacon }).await?;
        ensure!(found == Outcome::Assigned(Some(self.cohort)), "{found:?}");
        let seated = self.seated(source).await?;
        let dealers = seated[seated.len() - t..].to_vec();
        let starter = old_seats[usize::from(dealers[0]) - 1].0;
        let (run, from) = self.start_move(source, starter, &secrets, &dealers).await?;
        let Moved { transcript, held: now, .. } = self.deal_move(run, &from, &secrets, &old_seats, &moving).await?;
        ensure!(self.move_fault(run, &from, &transcript, &before).await?.is_none(), "a sound move has a fault");
        self.secrets = secrets;
        self.finish_move(run, &transcript).await?;
        self.transcript = Some(transcript);
        println!("a closed cohort's {} secrets go to its next heir", self.secrets.len());

        // The old shares are worth nothing with the new ones, but whoever lets one out still pays.
        let seat = dealers[0];
        let leaked = Leaked { cohort: source, run: from.places[0].0, item: from.places[0].1, seat };
        let share = before.piece(Leaf::Share(leaked.item, seat)).ok_or(anyhow!("no such share"))?;
        let question = leak_question(&self.config, &leaked, payer.value());
        let proof =
            possession::prove(&question, &[(self.secrets[0], &moving.shares[usize::from(seat) - 1][0])], &mut OsRng);
        self.client.send("show a share that got out", payer, Instruction::Leak { leaked, share, proof }).await?;
        let warden = self.client.read::<Cohort>(&source).await?.seats[usize::from(seat) - 1];
        ensure!(warden.standing == Standing::Excluded && warden.bond == 0, "{warden:?}");
        println!("a share of the old batch gets out, and costs the bond of the warden that had it");
        Ok(now)
    }

    /// A warden of the cohort at work leaves, and another is drawn for its seat. The cohort deals its secrets anew, and the
    /// one that left asks for its bond back. Returns it, with the time it asked.
    async fn repair(&mut self, held: &Held) -> Result<((AccountId, u64), Held)> {
        let (payer, cohort, seat) = (self.payer, self.cohort, 2);
        let leaving = self.seats[usize::from(seat) - 1].0;
        self.client.send("leave a cohort", leaving, Instruction::Leave { cohort }).await?;
        self.client.send("start the draw for a seat", payer, Instruction::StartReplacement { cohort, seat }).await?;
        let pool = self.pool().await?;
        let beacon = self.beacon().await?;
        let record: Cohort = self.client.read(&cohort).await?;
        let seated: Vec<_> = record.seats.iter().map(|warden| warden.account).collect();
        let seed = formation::seat_seed(cohort, seat, &self.client.read::<Beacon>(&beacon).await?.value);
        let proofs = draw::prove_other(&pool, &seed, &seated).map_err(|e| anyhow!("{e:?}"))?;
        let root = pool.prove(&[]).map_err(|e| anyhow!("{e:?}"))?.0;
        let drawn = draw::verify_other(&root, &seed, &seated, &proofs).map_err(|e| anyhow!("{e:?}"))?;
        let known = self.wardens.iter().find(|(warden, _)| *warden.value() == drawn).cloned();
        let newcomer = known.ok_or(anyhow!("a warden nobody knows"))?;
        let registration: Registration = self.client.read(&drawn).await?;
        let after = Registration { bond: registration.bond - SEAT_BOND, ..registration };
        let place = after.proof(&self.config, &drawn, &mut self.pool().await?).map_err(|e| anyhow!("{e:?}"))?;
        let outcome =
            self.client.send("post the draw for a seat", payer, Instruction::Replace { beacon, proofs, place }).await?;
        ensure!(outcome == Outcome::Id(drawn), "{outcome:?}");
        self.client.send("say ready for a seat", newcomer.0, Instruction::Ready { cohort, chat: [7; 32] }).await?;
        let before = self.seats[usize::from(seat) - 1].clone();
        self.seats[usize::from(seat) - 1] = newcomer;

        let record: Cohort = self.client.read(&cohort).await?;
        let first = match self.client.read::<Secret>(&self.secrets[0]).await?.state {
            State::Active { run, .. } => run,
            state => bail!("{state:?}"),
        };
        let able =
            (1..).zip(&record.seats).filter(|(_, warden)| warden.standing == Standing::Seated && warden.from <= first);
        let dealers: Vec<Seat> = able.map(|(seat, _)| seat).take(self.config.params.t()).collect();
        let starter = self.seats[usize::from(dealers[0]) - 1].0;
        let secrets = self.secrets.clone();
        let (run, from) = self.start_move(cohort, starter, &secrets, &dealers).await?;
        let mut dealt_by = self.seats.clone();
        dealt_by[usize::from(seat) - 1] = before;
        let Moved { transcript, held: now, .. } = self.deal_move(run, &from, &secrets, &dealt_by, held).await?;
        let old = self.transcript.clone().ok_or(anyhow!("no transcript"))?;
        ensure!(self.move_fault(run, &from, &transcript, &old).await?.is_none(), "a sound move has a fault");
        self.finish_move(run, &transcript).await?;
        self.transcript = Some(transcript);
        ensure!(self.client.read::<Cohort>(&cohort).await?.settled(), "a seat has no shares");
        println!("a warden leaves, another is drawn for its seat, and the cohort deals its secrets anew");

        let proof = self.proof(&leaving).await?;
        self.client
            .send("take a bond back (from when)", leaving, Instruction::TakeBond { cohort, seat, proof })
            .await?;
        Ok(((leaving, now_ms()?), now))
    }

    /// The one that left a seat takes its bond back.
    async fn take_bond(&mut self, (account, asked): (AccountId, u64)) -> Result<()> {
        wait((asked + UNBONDING_TIME + client::LAG).saturating_sub(now_ms()?)).await;
        let record: Cohort = self.client.read(&self.cohort).await?;
        let former = record.former.iter().find(|former| former.warden.account == *account.value());
        let (seat, bond) = former.map(|former| (former.seat, former.warden.bond)).ok_or(anyhow!("it never left"))?;
        let registration: Registration = self.client.read(account.value()).await?;
        let after = Registration { bond: registration.bond + bond, ..registration };
        let proof =
            after.proof(&self.config, account.value(), &mut self.pool().await?).map_err(|e| anyhow!("{e:?}"))?;
        let take = Instruction::TakeBond { cohort: self.cohort, seat, proof };
        self.client.send("take a bond back", account, take).await?;
        ensure!(
            self.client.read::<Registration>(account.value()).await?.bond == after.bond,
            "the bond did not come back"
        );
        println!("a warden that left takes its bond back");
        Ok(())
    }

    /// Someone has put secret `id` together from the shares of `t` seats, and shows it. `held` is what the seats hold.
    async fn misuse(&mut self, id: SecretId, held: &Held) -> Result<()> {
        let (payer, t) = (self.payer, self.config.params.t());
        let seats: Vec<Scalar> = (1..=t as u64).map(Scalar::from).collect();
        let whole = seats.iter().enumerate().fold(Scalar::ZERO, |sum, (i, x)| {
            let others = seats.iter().enumerate().filter(|(j, _)| *j != i).map(|(_, y)| y);
            let lambda = others.fold(Scalar::ONE, |product, y| product * y * (y - x).invert());
            sum + lambda * held.shares[i][0].signing_share().to_scalar()
        });
        let question = misuse_question(&self.config, &id, payer.value());
        let proof = possession::prove_whole(&question, &id, &whole, &mut OsRng);
        // Whoever saw that proof cannot send it as their own.
        let copied = Caller::Account(*self.seats[0].0.value());
        let copied = self.client.dry_run(copied, &Instruction::ReportMisuse { secret: id, proof }).await;
        ensure!(matches!(copied, Err(Error::Invalid)), "a proof that names another: {copied:?}");
        self.client.send("show a secret that got out", payer, Instruction::ReportMisuse { secret: id, proof }).await?;
        let state = self.client.read::<Secret>(&id).await?.state;
        ensure!(matches!(state, State::Over { .. }), "{state:?}");
        println!("a secret that got out without a release costs its cohort");
        Ok(())
    }

    /// What is in escrow is what the records say.
    async fn check_escrow(&self) -> Result<()> {
        let head: Head = self.client.read(&()).await?;
        let mut owed = head.kept;
        for (account, _) in &self.wardens {
            owed += self.client.read::<Registration>(account.value()).await?.bond;
        }
        for number in 0..head.cohorts {
            owed += self.client.read::<Cohort>(&number).await?.everyone().map(|warden| warden.bond).sum::<u128>();
        }
        // What the wardens can still earn with events that are not over.
        for number in 0..head.events {
            if self.client.read::<Event>(&number).await?.done.is_none() {
                for seat in self.config.params.seats() {
                    let gave = self.client.find::<Gift>(&(number, seat)).await?.is_some();
                    owed += if gave { 0 } else { EVENT_FEE };
                }
            }
        }
        let escrowed = self.client.escrowed(&self.config.asset).await?;
        ensure!(escrowed == owed, "{escrowed} in escrow, for {owed}");
        println!("the escrow holds what the records say: {owed}, of which the program keeps {}", head.kept);
        Ok(())
    }
}
