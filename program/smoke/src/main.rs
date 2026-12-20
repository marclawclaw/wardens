//! Deploys the `wardens` program to a LEZ v0.4.1 sequencer and takes it through what it can do:
//!
//! 1. wardens put up bonds, and one takes its bond back;
//! 2. a cohort is drawn, with a warden that does not show up if the cohort can do without it;
//! 3. the cohort generates a batch of secrets;
//! 4. a warden is summoned to show that it holds its shares, and does; another does not answer and loses its seat;
//! 5. the cohort computes a value from one secret, releases another to its recipient, and deletes the first;
//! 6. a dealer cheats one seat in the next batch, which that seat shows: the cohort closes, and its secrets go to another;
//! 7. in the other, a warden gives no part in an event and loses its seat, and one gives a wrong share of a released secret,
//!    which the recipient shows;
//! 8. a third cohort claims a wrong key, which anyone can show.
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
use wardens_core::anchor::{self, Challenge, Run, Stage};
use wardens_core::bond::Registration;
use wardens_core::cohort::{Cohort, Phase, Standing};
use wardens_core::message::{Instruction, Message, Outcome};
use wardens_core::pool::{self, Pool, Proof};
use wardens_core::program::{
    Action, Beacon, Caller, Capacities, Config, Error, EventType, Extension, Head, Request, Secret, State,
    MAX_CLOCK_SKEW,
};
use wardens_core::release::{self, Event, Gift, Given};
use wardens_core::store;
use wardens_core::summons::{self, Answer, Summons, SummonsId, MAX_ASKED};
use wardens_core::tokens::Asset;
use wardens_core::transcript::{Leaf, Piece, SignedDeal, Transcript};
use wardens_core::{draw, formation};
use wardens_threshold::derive::{Derivation, Part};
use wardens_threshold::release::{open_right_shares, Contribution, Release};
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
// The extension's event types, by position.
const RELEASE: u8 = 0;
const DERIVE: u8 = 1;
const RETIRE: u8 = 2;
/// Wardens in the pool beyond a cohort's seats.
const SPARE: u16 = 3;

struct Smoke {
    client: Client,
    config: Config,
    payer: AccountId,
    extension: [u8; 32],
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
    let actions = [Action::Release, Action::Derive, Action::Retire];
    let events = actions.map(|action| EventType { action, raiser: me }).to_vec();
    let extension = Extension { requesters: vec![me], events };
    let Outcome::Id(extension) =
        client.send("register extension", payer, Instruction::RegisterExtension(extension)).await?
    else {
        bail!("no extension id")
    };

    let (wardens, seats, secrets) = (vec![], vec![], vec![]);
    let (cohort, beacons, transcript, recipient) = (0, 0, None, EncryptionSecret::random(&mut OsRng));
    let mut smoke =
        Smoke { client, config, payer, extension, wardens, cohort, seats, secrets, recipient, beacons, transcript };
    let unbonded = smoke.bonds().await?;
    smoke.register(n + SPARE).await?;
    smoke.form(n > smoke.config.ready_quorum).await?;
    smoke.request(batch).await?;
    let held = smoke.honest().await?;
    smoke.summons(&held.shares).await?;
    smoke.releases(&held).await?;
    smoke.request(batch).await?;
    smoke.wrong_share().await?;
    smoke.move_on().await?;
    let held = smoke.honest().await?;
    smoke.failed_releases(&held).await?;
    smoke.form(false).await?;
    smoke.request(batch).await?;
    smoke.wrong_key().await?;
    smoke.collect(unbonded).await?;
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
            let (extension, payer) = (self.extension, *self.payer.value());
            let capacities = self.client.read::<Capacities>(&()).await?.digest();
            let events = vec![RELEASE, DERIVE, RETIRE];
            let request = Request { extension, events, recipient, value: 1_000, context, payer, capacities };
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
        let scope = anchor::scope(&self.config, self.cohort, run);
        let round = Round::new(scope, self.secrets.clone(), recipients).map_err(threshold)?;
        let deal = |seat| dkg::deal(&round, seat, &mut OsRng).map_err(threshold);
        let mut deals = self.config.params.seats().map(deal).collect::<Result<Vec<_>>>()?;
        tamper(&mut deals);
        let qualified = dkg::qualify(&round, &deals, &[]).map_err(threshold)?;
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
        let scope = anchor::scope(&self.config, self.cohort, run);
        let share_keys: Vec<_> = self.seats.iter().map(|(_, key)| *key.public().as_bytes()).collect();
        anchor::find_fault(&scope, &self.secrets, &share_keys, &transcript.anchor(), transcript)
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
        let challenge = Challenge::Share { secret: 0, dealer: 2, seat, header, dealt, opening };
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
    async fn raise(&mut self, item: usize, kind: u8, point: Option<Point>) -> Result<(u64, Event, Scope)> {
        let (secret, payer) = (self.secrets[item], *self.payer.value());
        let raise = Instruction::RaiseEvent { secret, kind, point: point.map(|point| point.eighth()), payer };
        let what = ["raise a release", "raise a derivation", "retire a secret"][usize::from(kind)];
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
    ) -> Result<Vec<Contribution>> {
        let recipient = self.recipient.public();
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
        let given = self.give_shares(held, 0, (event, scope), &seats, None).await?;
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
        let retire =
            Instruction::RaiseEvent { secret: self.secrets[0], kind: RETIRE, point: None, payer: *self.payer.value() };
        let late = self.client.dry_run(me, &retire).await;
        ensure!(matches!(late, Err(Error::WrongState)), "an event of a secret that is over: {late:?}");

        self.raise(1, RETIRE, None).await?;
        ensure!(self.is_over(1).await?, "a retired secret is not over");
        println!("a value is derived, a secret is released, and one is retired");
        Ok(())
    }

    /// Seat 2 gives no part in an event, and seat 3 a wrong share.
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
        let given = self.give_shares(held, 1, (event, scope), seats, Some(3)).await?;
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

    /// What is in escrow is what the records say.
    async fn check_escrow(&self) -> Result<()> {
        let head: Head = self.client.read(&()).await?;
        let mut owed = head.kept;
        for (account, _) in &self.wardens {
            owed += self.client.read::<Registration>(account.value()).await?.bond;
        }
        for number in 0..head.cohorts {
            owed += self.client.read::<Cohort>(&number).await?.seats.iter().map(|warden| warden.bond).sum::<u128>();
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
