//! The module's methods, and what connects them to LEZ through `lez_core`.
//!
//! The module builder makes the contract from [`AuctionModule`]. Every method answers with JSON: `{ "ok": true,
//! "result": … }` or `{ "ok": false, "error": … }`. Bytes are hex, amounts are decimal strings, and times are
//! milliseconds. What takes a transaction is a job: the method answers `{ "job": number }` at once, and `job(number)`
//! says how it went.
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use auction::{Auctions, Call, Command, Lot, Stage, Then, MAX_BIDS, STATE_SEED};
use serde::Deserialize;
use serde_json::{json, Value};
use wardens_core::message::{seed, Instruction, Message, Outcome};
use wardens_core::program::{Caller, Capacities, Head, Secret, State as SecretState};
use wardens_core::release::{scope, Event, Gift, Given};
use wardens_core::store::{key, Key as RecordKey};
use wardens_core::AccountId;
use wardens_node::ledger::{prepare, touched, Ledger, Reader, Touched};
use wardens_node::Result;
use wardens_threshold::release::Contribution;
use wardens_threshold::Point;

use crate::{amount, bytes32, derive, open_release, shown, Config, Key};

pub trait AuctionModule: Send + Sync + 'static {
    /// Sets the module up: `{ "program": hex, "account": hex }`, the auction program, and the account of the wallet open in
    /// `lez_core` that sells, bids and pays. Kept across restarts.
    fn configure(&self, config_json: String) -> String;
    /// What `configure` was given, or null.
    fn get_config(&self) -> String;
    /// The public accounts of the wallet that is open in `lez_core`.
    fn accounts(&self) -> String;

    /// `{ "now", "wardens", "maxBids", "auctions": [{ "number", "title", "seller", "reserve", "length", "secret", "stage",
    /// "closes", "shares": { "given", "needed" }, "bids": [{ "bidder", "sealed", "amount", "mine" }], "winner" }] }`, the
    /// newest first, read from LEZ. The stages are `making` (its key), `ready` (to start), `bidding`, `ended` (to be
    /// closed), `opening` (shares of the key come in), `openable`, `over` and `lost` (the wardens gave its key up).
    fn auctions(&self) -> String;

    /// Offers something: `{ "title", "reserve", "length" }`, where bids are taken for `length`. This account is the seller,
    /// and pays the wardens for a key. A job.
    fn open_auction(&self, lot_json: String) -> String;
    /// Starts the bidding, once the wardens have made the key. Anyone may. A job.
    fn start(&self, number: u64) -> String;
    /// Seals a bid and sends it. It takes the place of this account's earlier one. A job.
    fn bid(&self, number: u64, amount: String) -> String;
    /// Has the wardens release the key after closing time. Anyone may, and pays them for it. A job.
    fn close(&self, number: u64) -> String;
    /// Puts the released key together, and has the program open the bids with it. Anyone may. A job.
    fn settle(&self, number: u64) -> String;

    /// A job by its number: `{ "state": "waiting" | "done" | "failed", "result", "error" }`.
    fn job(&self, number: u64) -> String;

    fn on_context_ready(&self, _ctx: &RustModuleContext) {}
}

// It also brings `Mutex`.
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/generated/provider_gen.rs"));

/// A transaction waits for its block.
const SEND_TIMEOUT: Duration = Duration::from_secs(180);
const READ_TIMEOUT: Duration = Duration::from_secs(25);
/// LEZ refuses messages from the future, and its clock may be behind this one.
const LAG: u64 = 5_000;
/// Times a command is made, if others' keep coming first.
const TRIES: usize = 5;
/// Jobs kept after they ended.
const MAX_JOBS: usize = 256;
const CONFIG_FILE: &str = "config.json";

/// The time that messages carry.
fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_millis() as u64);
    now.saturating_sub(LAG)
}

fn answer(result: Result<Value>) -> String {
    match result {
        Ok(result) => json!({ "ok": true, "result": result }),
        Err(error) => json!({ "ok": false, "error": error }),
    }
    .to_string()
}

fn lez_error(error: impl std::fmt::Display) -> String {
    format!("lez_core: {error}")
}

fn accounts() -> Result<Vec<String>> {
    let found = modules().lez_core.list_accounts_with_timeout(READ_TIMEOUT).map_err(lez_error)?;
    let public = found.as_array().into_iter().flatten().filter(|account| account["is_public"] == true);
    Ok(public.filter_map(|account| account["account_id"].as_str().map(str::to_owned)).collect())
}

/// What `account` holds for `program`.
fn state_of(account: &AccountId, program: &AccountId) -> Result<Option<Vec<u8>>> {
    let found = modules().lez_core.get_account_public_with_timeout(&hex::encode(account), READ_TIMEOUT);
    let found = found.map_err(lez_error)?;
    if found.is_empty() {
        return Ok(None);
    }
    let found: Value = serde_json::from_str(&found).map_err(lez_error)?;
    let states = found["actor_states"].as_array().ok_or("lez_core: an account without actor states")?;
    let program = hex::encode(program);
    let own = states.iter().find(|state| state["program"].as_str().is_some_and(|id| id.eq_ignore_ascii_case(&program)));
    let Some(own) = own else { return Ok(None) };
    let data = own["data"].as_str().and_then(|data| hex::decode(data).ok()).ok_or("lez_core: state that is not hex")?;
    Ok((!data.is_empty()).then_some(data))
}

/// Wardens' records. Reads are remembered, so use a new one for each look at LEZ.
struct Records {
    wardens: AccountId,
    seen: RefCell<HashMap<RecordKey, Option<Vec<u8>>>>,
}

impl Records {
    fn new(wardens: AccountId) -> Self {
        Self { wardens, seen: RefCell::default() }
    }

    fn account(&self, key: &RecordKey) -> AccountId {
        derive(&self.wardens, &seed(key))
    }
}

impl Ledger for Records {
    fn read(&self, key: &RecordKey) -> Result<Option<Vec<u8>>> {
        if let Some(held) = self.seen.borrow().get(key) {
            return Ok(held.clone());
        }
        let held = state_of(&self.account(key), &self.wardens)?;
        self.seen.borrow_mut().insert(key.clone(), held.clone());
        Ok(held)
    }

    fn submit(&self, _: &AccountId, _: &Message) -> Result<bool> {
        Err("this only reads".into())
    }
}

/// The auctions on LEZ, as far as one account goes.
struct Market {
    program: AccountId,
    account: AccountId,
}

impl Market {
    fn new(config: &Config) -> Self {
        Self { program: config.program(), account: config.account() }
    }

    fn state(&self) -> AccountId {
        derive(&self.program, &STATE_SEED)
    }

    fn read(&self) -> Result<Auctions> {
        let Some(held) = state_of(&self.state(), &self.program)? else {
            // `lez_core` reads through its open wallet, and without one it finds nothing.
            return Err(match accounts() {
                Ok(accounts) if !accounts.is_empty() => "LEZ does not answer, or there is no such auction program",
                _ => "No LEZ wallet is open, or it has no accounts: open it in the LEZ wallet app",
            }
            .into());
        };
        borsh::from_slice(&held).map_err(|_| "this is not an auction program".into())
    }

    /// What the wardens have done for an auction.
    fn key(&self, records: &Records, auction: &auction::Auction) -> Result<Key> {
        match auction.stage {
            Stage::Making => Ok(match Reader(records).find::<Secret>(&auction.secret)?.map(|secret| secret.state) {
                Some(SecretState::Active { .. }) => Key::Made,
                Some(SecretState::Over { .. }) => Key::Lost,
                _ => Key::Waiting,
            }),
            Stage::Opening { .. } => {
                let released = self.released(records, auction)?;
                Ok(Key::Shares { given: released.shares.len(), needed: released.needed })
            }
            Stage::Bidding { .. } | Stage::Over { .. } => Ok(Key::Waiting),
        }
    }

    /// The shares that the wardens have released.
    fn released(&self, records: &Records, auction: &auction::Auction) -> Result<Released> {
        let reader = Reader(records);
        let number = reader.get::<Secret>(&auction.secret)?.last.ok_or("the key was not released")?;
        let (event, config) = (reader.get::<Event>(&number)?, reader.get::<Head>(&())?.config);
        let mut shares = Vec::new();
        for seat in config.params.seats() {
            if let Some(Gift { given: Given::Share(share), bad: None, .. }) = reader.find(&(number, seat))? {
                shares.push(share);
            }
        }
        Ok(Released { scope: scope(&config, number, &event), needed: config.params.t(), shares })
    }

    fn show(&self) -> Result<Value> {
        let (found, now) = (self.read()?, now());
        let records = Records::new(found.wardens);
        let show = |(number, auction)| Ok(shown(number, auction, self.key(&records, auction)?, &self.account, now));
        let auctions: Vec<_> = found.auctions.iter().enumerate().rev().map(show).collect::<Result<_>>()?;
        Ok(json!({
            "now": now,
            "wardens": hex::encode(found.wardens),
            "maxBids": MAX_BIDS,
            "auctions": auctions,
        }))
    }

    /// Packs an instruction for Wardens, which the program is to send, with what it takes to run there.
    fn prepare(&self, records: &Records, instruction: Instruction) -> Result<(Outcome, Call)> {
        let (outcome, message) = prepare(records, Caller::Program(self.program), now(), instruction)?;
        let Message::Execute { now, claims, .. } = message else { unreachable!("an instruction for the root") };
        Ok((outcome, Call { now, claims }))
    }

    /// Has the program carry out what `make` gives for the auctions as they are. `done` says whether they show that it did.
    fn send(
        &self,
        make: impl Fn(&Auctions, &Records) -> Result<Command>,
        done: impl Fn(&Auctions, &Command) -> bool,
    ) -> Result<()> {
        let mut refused = String::new();
        for _ in 0..TRIES {
            let auctions = self.read()?;
            let records = Records::new(auctions.wardens);
            let command = make(&auctions, &records)?;
            let message = borsh::to_vec(&command).expect("writing to memory");
            let then = auctions.clone().run(command.clone(), |account| *account == self.account)?;
            match transact(&self.reaches(&records, then)?, &message)? {
                Sent::Included if done(&self.read()?, &command) => return Ok(()),
                // Something that it was about changed on LEZ first.
                Sent::Included => refused = "something else changed on LEZ first".into(),
                Sent::Refused(why) => refused = format!("LEZ refused it: {why}"),
            }
        }
        Err(refused)
    }

    /// The accounts that a command reaches: the program's own first, which it goes to.
    fn reaches(&self, records: &Records, then: Then) -> Result<Vec<Touched>> {
        let own = |account, signs| Touched { account, program: self.program, signs };
        let mut reached = vec![own(self.state(), false), own(self.account, true)];
        match then {
            Then::Nothing | Then::Within { .. } => {}
            Then::Read { secret, .. } => {
                let account = records.account(&key::<Secret>(&secret));
                reached.push(Touched { account, program: records.wardens, signs: false });
            }
            Then::Tell { instruction, call } => {
                let head = records.read(&wardens_core::message::root_key())?.ok_or("Wardens are not on LEZ")?;
                let caller = Caller::Program(self.program);
                let message = Message::Execute { caller, now: call.now, instruction, claims: call.claims };
                let all = touched(&records.wardens, &head, &self.account, &message, &derive)?;
                // It is the program that calls Wardens, so this account signs nothing for them.
                let own = |actor: &Touched| (actor.account, actor.program) == (self.account, records.wardens);
                reached.extend(all.into_iter().filter(|actor| !own(actor)));
            }
        }
        Ok(reached)
    }

    fn open(&self, lot: Lot) -> Result<Value> {
        let make = |auctions: &Auctions, records: &Records| {
            let capacities = Reader(records).get::<Capacities>(&())?.digest();
            let request = auction::request(auctions.auctions.len() as u32, self.account, capacities);
            let (outcome, call) = self.prepare(records, request)?;
            let Outcome::Id(secret) = outcome else { return Err("Wardens gave no id".into()) };
            Ok(Command::Open { lot: lot.clone(), payer: self.account, capacities, secret, call })
        };
        let done = |auctions: &Auctions, command: &Command| {
            let Command::Open { secret, .. } = command else { return false };
            auctions.auctions.iter().any(|auction| auction.secret == *secret)
        };
        self.send(make, done).map(|()| Value::Null)
    }

    fn start(&self, number: u32) -> Result<Value> {
        let make = |_: &Auctions, _: &Records| Ok(Command::Start { number, now: now() });
        let done =
            |auctions: &Auctions, _: &Command| auctions.get(number).is_ok_and(|auction| auction.stage != Stage::Making);
        self.send(make, done).map(|()| Value::Null)
    }

    fn bid(&self, number: u32, amount: u128) -> Result<Value> {
        let make = |auctions: &Auctions, _: &Records| {
            let Stage::Bidding { key, .. } = auctions.get(number)?.stage else {
                return Err("the auction is not taking bids".into());
            };
            let mut random = [0; 64];
            getrandom::getrandom(&mut random).map_err(|error| error.to_string())?;
            let sealed = auction::seal(&key, &self.account, amount, &random).ok_or("the auction's key is no key")?;
            Ok(Command::Bid { number, bidder: self.account, sealed, now: now() })
        };
        let done = |auctions: &Auctions, command: &Command| {
            let Command::Bid { sealed, .. } = command else { return false };
            auctions.get(number).is_ok_and(|auction| auction.bids.iter().any(|bid| bid.sealed == *sealed))
        };
        self.send(make, done).map(|()| Value::Null)
    }

    fn close(&self, number: u32) -> Result<Value> {
        let make = |auctions: &Auctions, records: &Records| {
            let release = auction::release(auctions.get(number)?.secret, self.account);
            let (_, call) = self.prepare(records, release)?;
            Ok(Command::Close { number, payer: self.account, call })
        };
        let done = |auctions: &Auctions, _: &Command| {
            auctions.get(number).is_ok_and(|auction| !matches!(auction.stage, Stage::Bidding { .. }))
        };
        self.send(make, done).map(|()| Value::Null)
    }

    fn settle(&self, number: u32) -> Result<Value> {
        let make = |auctions: &Auctions, records: &Records| {
            let found = auctions.get(number)?;
            let Stage::Opening { key } = found.stage else {
                return Err("the auction's bids are not being opened".into());
            };
            let Released { scope, needed, shares } = self.released(records, found)?;
            if shares.len() < needed {
                return Err(format!(
                    "the wardens have released {} shares of the key so far, and it takes {needed}",
                    shares.len()
                ));
            }
            let key = Point::from_vetted(key).ok_or("the auction's key is no key")?;
            let secret = open_release(&scope, &found.secret, &key, needed, &shares);
            let secret = secret.ok_or("too many of the shares are wrong: wait for more wardens to give theirs")?;
            Ok(Command::Settle { number, secret })
        };
        let done = |auctions: &Auctions, _: &Command| {
            auctions.get(number).is_ok_and(|auction| matches!(auction.stage, Stage::Over { .. }))
        };
        self.send(make, done).map(|()| Value::Null)
    }
}

/// A release of an auction's key.
struct Released {
    scope: wardens_threshold::Scope,
    needed: usize,
    shares: Vec<Contribution>,
}

enum Sent {
    Included,
    /// It is not on LEZ, and never will be.
    Refused(String),
}

/// Sends a message to the first of `reached`, and waits until it is in a block.
fn transact(reached: &[Touched], message: &Vec<u8>) -> Result<Sent> {
    let accounts: Vec<_> = reached.iter().map(|actor| hex::encode(actor.account)).collect();
    let programs: Vec<_> = reached.iter().map(|actor| hex::encode(actor.program)).collect();
    let signers: Vec<_> = reached.iter().map(|actor| actor.signs).collect();
    let (accounts, signers, programs) = (json!(accounts), json!(signers), json!(programs));
    let lez = &modules().lez_core;
    let sent = lez.send_generic_public_transaction_with_timeout(
        &accounts,
        0,
        &signers,
        message,
        "",
        &programs,
        "",
        false,
        SEND_TIMEOUT,
    );
    let sent: Value = serde_json::from_str(&sent.map_err(lez_error)?).map_err(lez_error)?;
    let hash = sent["tx_hash"].as_str().filter(|hash| sent["success"] == true && !hash.is_empty());
    let Some(hash) = hash else { return Ok(Sent::Refused(sent["error"].to_string())) };
    if !lez.poll_transaction_status_with_timeout(hash, SEND_TIMEOUT).map_err(lez_error)? {
        return Err(format!("not in a block yet: {hash}"));
    }
    Ok(Sent::Included)
}

#[derive(Default)]
struct State {
    dir: Option<PathBuf>,
    config: Option<Config>,
    /// Why what was saved is not used.
    error: Option<String>,
    /// `None` while it is under way.
    jobs: BTreeMap<u64, Option<Result<Value>>>,
    last_job: u64,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    /// Held by the job that is sending: an account's transactions go one after another.
    sending: Mutex<()>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct Module(Arc<Shared>);

fn save(dir: &Path, config: &Config) -> std::io::Result<()> {
    let (path, new) = (dir.join(CONFIG_FILE), dir.join(format!("{CONFIG_FILE}.new")));
    std::fs::create_dir_all(dir)?;
    std::fs::write(&new, json!(config).to_string())?;
    std::fs::rename(new, path)
}

impl Module {
    fn market(&self) -> Result<Market> {
        let state = lock(&self.0.state);
        let why = || state.error.clone().unwrap_or_else(|| "configure the module first".into());
        state.config.as_ref().map(Market::new).ok_or_else(why)
    }

    /// Does something in a thread of its own.
    fn job(&self, work: impl FnOnce(&Market) -> Result<Value> + Send + 'static) -> String {
        let begin = || {
            let market = self.market()?;
            let mut state = lock(&self.0.state);
            state.last_job += 1;
            let number = state.last_job;
            state.jobs.insert(number, None);
            while state.jobs.len() > MAX_JOBS {
                let Some(ended) = state.jobs.iter().find(|(_, job)| job.is_some()).map(|(number, _)| *number) else {
                    break;
                };
                state.jobs.remove(&ended);
            }
            let shared = self.0.clone();
            std::thread::spawn(move || {
                let result = {
                    let _sending = lock(&shared.sending);
                    work(&market)
                };
                if let Some(job) = lock(&shared.state).jobs.get_mut(&number) {
                    *job = Some(result);
                }
            });
            Ok(json!({ "job": number }))
        };
        answer(begin())
    }

    /// The same about an auction.
    fn about(&self, number: u64, work: impl FnOnce(&Market, u32) -> Result<Value> + Send + 'static) -> String {
        self.job(move |market| work(market, number.try_into().map_err(|_| "there is no such auction")?))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LotJson {
    title: String,
    reserve: String,
    length: u64,
}

impl AuctionModule for Module {
    fn on_context_ready(&self, context: &RustModuleContext) {
        let dir = PathBuf::from(&context.instance_persistence_path);
        let mut state = lock(&self.0.state);
        match std::fs::read_to_string(dir.join(CONFIG_FILE)) {
            Ok(saved) => match Config::parse(&saved) {
                Ok(config) => state.config = Some(config),
                Err(error) => state.error = Some(error),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => state.error = Some(format!("the saved configuration: {error}")),
        }
        state.dir = Some(dir);
    }

    fn configure(&self, config_json: String) -> String {
        let set = || {
            let config = Config::parse(&config_json)?;
            let mut state = lock(&self.0.state);
            let dir = state.dir.as_ref().ok_or("the module has no directory yet")?;
            save(dir, &config).map_err(|error| format!("{}: {error}", dir.display()))?;
            let answer = json!(config);
            state.config = Some(config);
            Ok(answer)
        };
        answer(set())
    }

    fn get_config(&self) -> String {
        answer(Ok(json!(lock(&self.0.state).config)))
    }

    fn accounts(&self) -> String {
        answer(accounts().map(|accounts| json!(accounts)))
    }

    fn auctions(&self) -> String {
        answer(self.market().and_then(|market| market.show()))
    }

    fn open_auction(&self, lot_json: String) -> String {
        self.job(move |market| {
            let read: LotJson = serde_json::from_str(&lot_json).map_err(|error| format!("not a lot: {error}"))?;
            let LotJson { title, reserve, length } = read;
            market.open(Lot { seller: market.account, title, reserve: amount(&reserve)?, length })
        })
    }

    fn start(&self, number: u64) -> String {
        self.about(number, |market, number| market.start(number))
    }

    fn bid(&self, number: u64, amount: String) -> String {
        self.about(number, move |market, number| market.bid(number, crate::amount(&amount)?))
    }

    fn close(&self, number: u64) -> String {
        self.about(number, |market, number| market.close(number))
    }

    fn settle(&self, number: u64) -> String {
        self.about(number, |market, number| market.settle(number))
    }

    fn job(&self, number: u64) -> String {
        let state = lock(&self.0.state);
        let job = state.jobs.get(&number).ok_or_else(|| format!("there is no job {number}, or no more"));
        answer(job.map(|job| match job {
            None => json!({ "state": "waiting" }),
            Some(Ok(result)) => json!({ "state": "done", "result": result }),
            Some(Err(error)) => json!({ "state": "failed", "error": error }),
        }))
    }
}

/// Called by the generated code when the module is loaded.
#[no_mangle]
pub extern "Rust" fn logos_module_install() {
    install::<Module>();
}
