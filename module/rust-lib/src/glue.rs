//! The module's methods, and what connects the node to `lez_core` and `chat_module`.
//!
//! The module builder makes the contract from [`WardensModule`]. Every method answers with JSON: `{ "ok": true,
//! "result": … }` or `{ "ok": false, "error": … }`. Bytes are hex, and amounts are decimal strings.
//!
//! One thread runs the node. What takes a transaction is a job: the method answers with its number at once, and
//! `job(number)` says how it went.
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use wardens_core::cohort::Cohort;
use wardens_core::message::{root_key, seed, Instruction, Message};
use wardens_core::program::{Head, Secret};
use wardens_core::store::Key;
use wardens_core::AccountId;
use wardens_node::ledger::{changes, touched, Ledger, Reader};
use wardens_node::{Address, Change, Chat, Node, Result, Vault};

use crate::files::Files;
use crate::{bytes32, derive, json, Config};

pub trait WardensModule: Send + Sync + 'static {
    /// Sets the module up and starts its node: `{ "program": hex, "account": hex, "deliveryPreset"?, "times"? }`. The
    /// account is one of the wallet that is open in `lez_core`: it bonds, signs and pays the fees. Kept across restarts.
    fn configure(&self, config_json: String) -> String;
    /// What `configure` was given, or null.
    fn get_config(&self) -> String;
    /// How the node is doing: `{ configured, error, chat, node: { account, chat, share_key, cohorts }, events }`.
    fn status(&self) -> String;

    /// Becomes a warden, with a bond. A job.
    fn register_warden(&self, bond: String) -> String;
    /// Puts more up. A job.
    fn add_bond(&self, amount: String) -> String;
    /// Asks for some of the bond back. It can be collected after the program's unbonding time. A job.
    fn unbond(&self, amount: String) -> String;
    /// Collects what was asked back. A job.
    fn collect_bond(&self) -> String;

    /// Registers an extension, which says who may request secrets and what releases them: `{ "requesters": [caller],
    /// "events": [{ "action": "release" | "releaseToNamed" | "derive", "raiser": caller }] }`, with a caller `{ "account":
    /// hex }` or `{ "program": hex }`. A job, whose result has the extension's `id`.
    fn register_extension(&self, extension_json: String) -> String;
    /// Requests a secret as the configured account, which pays the fee: `{ "extension": hex, "events": [position],
    /// "recipient": hex, "value": decimal, "context": hex }`. A job, whose result has the secret's `id`.
    fn request_secret(&self, request_json: String) -> String;

    /// A job by its number: `{ "state": "waiting" | "done" | "failed", "what", "result", "error" }`.
    fn job(&self, number: u64) -> String;

    /// The program's configuration and counts, read from LEZ.
    fn program(&self) -> String;
    /// A secret by its id, read from LEZ.
    fn secret(&self, id: String) -> String;
    /// A cohort by its number, read from LEZ.
    fn cohort(&self, number: u64) -> String;

    fn on_context_ready(&self, _ctx: &RustModuleContext) {}
}

// It also brings `Mutex`.
include!(concat!(env!("CARGO_MANIFEST_DIR"), "/generated/provider_gen.rs"));

/// A transaction waits for its block.
const SEND_TIMEOUT: Duration = Duration::from_secs(180);
const READ_TIMEOUT: Duration = Duration::from_secs(25);
const CHAT_TIMEOUT: Duration = Duration::from_secs(60);
/// Between two looks at everything.
const TICK: Duration = Duration::from_secs(5);
/// LEZ refuses messages from the future, and its clock may be behind this one.
const LAG: u64 = 5_000;
/// A conversation with one warden is made anew after this long: one that restarted is no longer in the old one.
const DIRECT_LIFE: Duration = Duration::from_secs(600);
/// Others' conversations with this warden alone are forgotten after this long.
const DIRECT_IDLE: u64 = 3_600_000;
/// Jobs kept after they ended.
const MAX_JOBS: usize = 256;
/// Before another try to join the chat's network.
const JOIN_AGAIN: Duration = Duration::from_secs(60);
/// Messages kept from each warden between two looks. The deals of a batch are some.
const MAX_HEARD: usize = 256;

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_millis() as u64)
}

fn answer(result: Result<Value>) -> String {
    match result {
        Ok(result) => json!({ "ok": true, "result": result }),
        Err(error) => json!({ "ok": false, "error": error }),
    }
    .to_string()
}

/// LEZ through `lez_core`. Reads are remembered until something is sent, so use a new one for each look at LEZ.
struct Lez {
    program: AccountId,
    seen: RefCell<HashMap<Key, Option<Vec<u8>>>>,
}

impl Lez {
    fn new(program: AccountId) -> Self {
        Self { program, seen: RefCell::default() }
    }

    fn account(&self, key: &Key) -> Result<Option<Vec<u8>>> {
        let id = hex::encode(derive(&self.program, &seed(key)));
        let account = modules().lez_core.get_account_public_with_timeout(&id, READ_TIMEOUT);
        let account = account.map_err(|error| format!("lez_core: {error}"))?;
        if account.is_empty() {
            return Ok(None);
        }
        let account: Value = serde_json::from_str(&account).map_err(|error| format!("lez_core: {error}"))?;
        let program = hex::encode(self.program);
        let states = account["actor_states"].as_array().ok_or("lez_core: an account without actor states")?;
        let own =
            states.iter().find(|state| state["program"].as_str().is_some_and(|id| id.eq_ignore_ascii_case(&program)));
        let Some(own) = own else { return Ok(None) };
        let data =
            own["data"].as_str().and_then(|data| hex::decode(data).ok()).ok_or("lez_core: state that is not hex")?;
        Ok((!data.is_empty()).then_some(data))
    }
}

impl Ledger for Lez {
    fn read(&self, key: &Key) -> Result<Option<Vec<u8>>> {
        if let Some(held) = self.seen.borrow().get(key) {
            return Ok(held.clone());
        }
        let mut held = self.account(key)?;
        if held.is_none() {
            // `lez_core` answers the same when there is no such account and when it could not ask. If it can read the
            // root before and after, it could ask.
            let root = root_key();
            if *key == root || self.account(&root)?.is_none() {
                return Err("LEZ does not answer, or the program has not been started".into());
            }
            held = self.account(key)?;
            if held.is_none() && self.account(&root)?.is_none() {
                return Err("LEZ does not answer".into());
            }
        }
        self.seen.borrow_mut().insert(key.clone(), held.clone());
        Ok(held)
    }

    fn submit(&self, account: &AccountId, message: &Message) -> Result<()> {
        let head = self.read(&root_key())?.unwrap_or_default();
        let touched = touched(&self.program, &head, account, message, &derive)?;
        let changes = changes(&head, message)?;
        self.seen.borrow_mut().clear();
        let accounts: Vec<_> = touched.iter().map(|touched| hex::encode(touched.account)).collect();
        let programs: Vec<_> = touched.iter().map(|touched| hex::encode(touched.program)).collect();
        let signers: Vec<_> = touched.iter().map(|touched| touched.signs).collect();
        let message = borsh::to_vec(message).expect("writing to memory");
        let lez = &modules().lez_core;
        let sent = lez
            .send_generic_public_transaction_with_timeout(
                &json!(accounts),
                0,
                &json!(signers),
                &message,
                "",
                &json!(programs),
                "",
                false,
                SEND_TIMEOUT,
            )
            .map_err(|error| format!("lez_core: {error}"))?;
        let sent: Value = serde_json::from_str(&sent).map_err(|error| format!("lez_core: {error}"))?;
        let hash = sent["tx_hash"].as_str().filter(|hash| sent["success"] == true && !hash.is_empty());
        let Some(hash) = hash else { return Err(format!("LEZ refused it: {}", sent["error"])) };
        let included = lez.poll_transaction_status_with_timeout(hash, SEND_TIMEOUT);
        if !included.map_err(|error| format!("lez_core: {error}"))? {
            return Err(format!("not in a block yet: {hash}"));
        }
        // `lez_core` does not say how it went, so see whether any of it is there.
        for (key, held) in &changes {
            if self.account(key)?.as_ref() == Some(held) {
                return Ok(());
            }
        }
        Err(format!("it changed nothing on LEZ: {hash}"))
    }
}

/// What `chat_module` decided, in the answer that the client hands over.
fn chat_result(answer: std::result::Result<Value, logos_rust_sdk::LogosError>) -> Result<Value> {
    let mut answer = answer.map_err(|error| format!("chat_module: {error}"))?;
    if answer["success"] == true {
        return Ok(answer["value"].take());
    }
    Err(format!("chat_module: {}", answer["error"].as_str().unwrap_or("no reason given")))
}

fn text(value: Value) -> Result<String> {
    value.as_str().map(str::to_owned).ok_or_else(|| format!("chat_module: no id in {value}"))
}

/// Logos Chat through `chat_module`.
#[derive(Default)]
struct ChatClient {
    /// Conversations with one warden, and since when.
    direct: RefCell<BTreeMap<Address, (String, Instant)>>,
}

impl ChatClient {
    fn conversations(&self) -> Result<Vec<chat_module::Conversation>> {
        let conversations = modules().chat_module.list_conversations_with_timeout(CHAT_TIMEOUT);
        conversations.map_err(|error| format!("chat_module: {error}"))
    }

    /// Forgets others' conversations with this warden alone that have gone quiet.
    fn tidy(&self) -> Result<()> {
        let own: Vec<_> = self.direct.borrow().values().map(|(id, _)| id.clone()).collect();
        let idle = now_ms().saturating_sub(DIRECT_IDLE) as i64;
        for conversation in self.conversations()? {
            let wardens = conversation.preview.as_deref().is_some_and(|preview| preview.starts_with("wardens1:"));
            let old = conversation.last_activity_ms < idle && !own.contains(&conversation.convo_id);
            if conversation.kind == "direct" && wardens && old {
                chat_result(
                    modules().chat_module.delete_conversation_with_timeout(&conversation.convo_id, CHAT_TIMEOUT),
                )?;
            }
        }
        Ok(())
    }
}

impl Chat for ChatClient {
    fn create(&self, name: &str) -> Result<String> {
        text(chat_result(modules().chat_module.create_group_conversation_with_timeout(name, "", CHAT_TIMEOUT))?)
    }

    fn groups(&self) -> Result<Vec<(String, String)>> {
        let groups = self.conversations()?.into_iter().filter(|known| known.kind == "group" && !known.history_only);
        Ok(groups.map(|group| (group.convo_id, group.name.unwrap_or_default())).collect())
    }

    fn members(&self, group: &str) -> Result<Vec<(Address, bool)>> {
        let members = modules().chat_module.list_group_members_with_timeout(group, CHAT_TIMEOUT);
        let members = members.map_err(|error| format!("chat_module: {error}"))?;
        members.into_iter().map(|member| Ok((bytes32(&member.address)?, member.pending))).collect()
    }

    fn add(&self, group: &str, members: &[Address]) -> Result<()> {
        let members: Vec<_> = members.iter().map(hex::encode).collect();
        chat_result(modules().chat_module.add_group_members_with_timeout(group, &json!(members), CHAT_TIMEOUT))
            .map(drop)
    }

    fn send(&self, group: &str, text: &str) -> Result<()> {
        chat_result(modules().chat_module.send_message_with_timeout(group, text, CHAT_TIMEOUT)).map(drop)
    }

    fn tell(&self, to: &Address, message: &str) -> Result<()> {
        let known = self.direct.borrow().get(to).cloned();
        let id = match known {
            Some((id, since)) if since.elapsed() < DIRECT_LIFE => id,
            _ => {
                let made = modules().chat_module.create_conversation_with_timeout(&hex::encode(to), CHAT_TIMEOUT);
                let id = text(chat_result(made)?)?;
                self.direct.borrow_mut().insert(*to, (id.clone(), Instant::now()));
                id
            }
        };
        self.send(&id, message)
    }
}

/// What the wardens that this one has a seat with said since the last look. Anyone can write to it, and a look can take a
/// while, so others are not kept, and nobody takes up the room of another.
#[derive(Default)]
struct Inbox(Mutex<BTreeMap<Address, Vec<(String, String)>>>);

impl Inbox {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<Address, Vec<(String, String)>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(&self, sender: &Address, conversation: String, content: String) {
        if let Some(heard) = self.lock().get_mut(sender).filter(|heard| heard.len() < MAX_HEARD) {
            heard.push((conversation, content));
        }
    }

    fn take(&self) -> Vec<(Address, String, String)> {
        let mut heard = Vec::new();
        for (sender, messages) in self.lock().iter_mut() {
            heard.extend(messages.drain(..).map(|(conversation, content)| (*sender, conversation, content)));
        }
        heard
    }

    fn listen_to(&self, wardens: BTreeSet<Address>) {
        let mut heard = self.lock();
        heard.retain(|sender, _| wardens.contains(sender));
        wardens.into_iter().for_each(|warden| drop(heard.entry(warden).or_default()));
    }
}

/// This warden's connection to Logos Chat.
#[derive(Default)]
struct Phone {
    inbox: Arc<Inbox>,
    line: Mutex<Line>,
}

#[derive(Default)]
struct Line {
    listener: Option<JoinHandle<()>>,
    joined: Option<Instant>,
}

impl Phone {
    /// This warden's address, once the chat can be used. Does not wait for that.
    fn connect(&self, config: &Config) -> Result<String> {
        let mut line = self.line.lock().unwrap_or_else(PoisonError::into_inner);
        if line.listener.as_ref().is_none_or(JoinHandle::is_finished) {
            // Before it joins, so that nothing is missed.
            let mut chat = modules().chat_module;
            let messages = chat.on_message_received().map_err(|error| format!("chat_module: {error}"))?;
            let inbox = self.inbox.clone();
            line.listener = Some(std::thread::spawn(move || {
                for event in messages {
                    let Some(message) = chat_module::ChatModuleClient::decode_message_received(&event) else {
                        continue;
                    };
                    let Ok(sender) = bytes32(&message.sender) else { continue };
                    inbox.put(&sender, message.convo_id, message.content);
                }
            }));
        }
        let state = if line.joined.is_some() { online() } else { Err("chat_module was not asked to join".into()) };
        match state {
            Ok(true) => own_address(),
            Ok(false) => Err("chat_module has not joined its network yet".into()),
            Err(error) => {
                if line.joined.is_none_or(|last| last.elapsed() > JOIN_AGAIN) {
                    line.joined = Some(Instant::now());
                    join(config)?;
                    return Err("chat_module is joining its network".into());
                }
                Err(error)
            }
        }
    }
}

/// The chat while it cannot be used.
struct Offline;

const OFFLINE: &str = "the chat is not connected";

impl Chat for Offline {
    fn create(&self, _: &str) -> Result<String> {
        Err(OFFLINE.into())
    }

    fn groups(&self) -> Result<Vec<(String, String)>> {
        Err(OFFLINE.into())
    }

    fn members(&self, _: &str) -> Result<Vec<(Address, bool)>> {
        Err(OFFLINE.into())
    }

    fn add(&self, _: &str, _: &[Address]) -> Result<()> {
        Err(OFFLINE.into())
    }

    fn send(&self, _: &str, _: &str) -> Result<()> {
        Err(OFFLINE.into())
    }

    fn tell(&self, _: &Address, _: &str) -> Result<()> {
        Err(OFFLINE.into())
    }
}

struct Running {
    config: Config,
    chat: ChatClient,
    node: Node,
    address: String,
    tidied: Instant,
}

/// Where a node keeps its address in Logos Chat, to start without the chat.
const ADDRESS_FILE: &str = "chat-address";

impl Running {
    fn start(config: Config, dir: &std::path::Path, chat: &Result<String>) -> Result<Self> {
        // A warden is an account of a program. Another account's files are not this one's.
        let name = format!("{}-{}", &config.program[..16], &config.account[..16]);
        let files: Box<dyn Vault + Send> = Box::new(Files::open(&dir.join(name))?);
        let address = match chat {
            Ok(address) => {
                files.save(ADDRESS_FILE, address.as_bytes())?;
                address.clone()
            }
            Err(error) => {
                let saved = files.load(ADDRESS_FILE)?.ok_or_else(|| error.clone())?;
                String::from_utf8(saved).map_err(|error| error.to_string())?
            }
        };
        let node = Node::new(config.account(), bytes32(&address)?, config.times.timing(), files)?;
        Ok(Self { config, chat: ChatClient::default(), node, address, tidied: Instant::now() })
    }
}

fn join(config: &Config) -> Result<()> {
    let preset = Some(config.delivery_preset.clone()).filter(|preset| !preset.is_empty());
    let settings = chat_module::ChatConfig { delivery_preset: preset, log_level: Some("warn".into()) };
    chat_result(modules().chat_module.init_with_timeout(&settings, CHAT_TIMEOUT)).map(drop)
}

fn own_address() -> Result<String> {
    modules().chat_module.get_address_with_timeout(CHAT_TIMEOUT).map_err(|error| format!("chat_module: {error}"))
}

/// Whether the chat can be used. It goes offline for a moment now and then, and catches up.
fn online() -> Result<bool> {
    let status = modules().chat_module.status_with_timeout(CHAT_TIMEOUT);
    let status = status.map_err(|error| format!("chat_module: {error}"))?;
    match status.delivery_state.as_str() {
        "online" | "offline" => Ok(true),
        "error" | "stopped" => Err(format!("chat_module: {} {}", status.delivery_state, status.detail)),
        _ => Ok(false),
    }
}

enum Task {
    Register(u128),
    Bond(Change),
    Instruct(Box<Instruction>),
}

struct Job {
    what: &'static str,
    task: Option<Task>,
    result: Option<Result<Value>>,
}

#[derive(Default)]
struct State {
    dir: Option<PathBuf>,
    config: Option<Config>,
    /// Why there is no node, or what its last look failed at.
    error: Option<String>,
    node: Value,
    jobs: BTreeMap<u64, Job>,
    last_job: u64,
    waiting: VecDeque<u64>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    phone: Phone,
    wake: Condvar,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs the node, for ever.
    fn run(&self) {
        let mut running: Option<Running> = None;
        loop {
            let (config, dir) = {
                let state = self.state();
                (state.config.clone(), state.dir.clone())
            };
            if let (Some(config), Some(dir)) = (config, dir) {
                let result = self.look(&mut running, config, &dir);
                let mut state = self.state();
                state.error = result.err();
                if let Some(running) = &running {
                    let events: Vec<_> = running.node.events().collect();
                    state.node = json!({ "status": running.node.status(), "events": events });
                }
            }
            let state = self.state();
            if state.waiting.is_empty() {
                drop(self.wake.wait_timeout(state, TICK));
            }
        }
    }

    fn look(&self, running: &mut Option<Running>, config: Config, dir: &std::path::Path) -> Result<()> {
        if running.as_ref().is_some_and(|running| running.config != config) {
            *running = None;
        }
        // Without the chat, a warden still has duties on LEZ: whoever does not answer there loses its seat.
        let chat = self.phone.connect(&config);
        if let (Some(known), Ok(address)) = (&running, &chat) {
            if known.address != *address {
                *running = None;
            }
        }
        let running = match running {
            Some(running) => running,
            None => running.insert(Running::start(config, dir, &chat)?),
        };
        let next = || {
            let mut state = self.state();
            let number = state.waiting.pop_front()?;
            let task = state.jobs.get_mut(&number)?.task.take()?;
            Some((number, task))
        };
        while let Some((number, task)) = next() {
            let result = perform(&mut running.node, running.config.program(), task);
            if let Some(job) = self.state().jobs.get_mut(&number) {
                job.result = Some(result);
            }
        }
        let now = now_ms().saturating_sub(LAG);
        for (sender, group, content) in self.phone.inbox.take() {
            running.node.hear(sender, &group, &content, now);
        }
        // Fails where the sequencer or the program does not answer, before the node concludes anything from that.
        let lez = Lez::new(running.config.program());
        lez.read(&root_key())?;
        let offline = Offline;
        let used: &dyn Chat = if chat.is_ok() { &running.chat } else { &offline };
        running.node.tick(&lez, used, now);
        self.phone.inbox.listen_to(running.node.wardens());
        chat?;
        if running.tidied.elapsed() > Duration::from_millis(DIRECT_IDLE) {
            running.tidied = Instant::now();
            running.chat.tidy()?;
        }
        Ok(())
    }

    fn start_job(&self, what: &'static str, task: Result<Task>) -> String {
        let start = || {
            let task = task?;
            let mut state = self.state();
            if state.config.is_none() {
                return Err("configure the module first".into());
            }
            state.last_job += 1;
            let number = state.last_job;
            state.jobs.insert(number, Job { what, task: Some(task), result: None });
            state.waiting.push_back(number);
            while state.jobs.len() > MAX_JOBS {
                let Some(ended) = state.jobs.iter().find(|(_, job)| job.result.is_some()).map(|(n, _)| *n) else {
                    break;
                };
                state.jobs.remove(&ended);
            }
            self.wake.notify_all();
            Ok(json!({ "job": number }))
        };
        answer(start())
    }

    fn read<T>(&self, read: impl FnOnce(&Reader) -> Result<T>, show: impl FnOnce(&T) -> Value) -> String {
        let find = || {
            let config = self.state().config.clone().ok_or("configure the module first")?;
            let lez = Lez::new(config.program());
            Ok(show(&read(&Reader(&lez))?))
        };
        answer(find())
    }
}

fn perform(node: &mut Node, program: AccountId, task: Task) -> Result<Value> {
    let (lez, now) = (Lez::new(program), now_ms().saturating_sub(LAG));
    match task {
        Task::Register(bond) => node.register(&lez, now, bond).map(|()| Value::Null),
        Task::Bond(change) => node.change_bond(&lez, now, change).map(|()| Value::Null),
        Task::Instruct(instruction) => node.instruct(&lez, now, *instruction).map(|outcome| json::outcome(&outcome)),
    }
}

#[derive(Default)]
struct Wardens(Arc<Shared>);

const CONFIG_FILE: &str = "config.json";

impl WardensModule for Wardens {
    fn on_context_ready(&self, context: &RustModuleContext) {
        let dir = PathBuf::from(&context.instance_persistence_path);
        let mut state = self.0.state();
        match std::fs::read_to_string(dir.join(CONFIG_FILE)) {
            Ok(saved) => match Config::parse(&saved) {
                Ok(config) => state.config = Some(config),
                Err(error) => state.error = Some(error),
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => state.error = Some(format!("the saved configuration: {error}")),
        }
        if state.dir.replace(dir).is_none() {
            let shared = self.0.clone();
            std::thread::spawn(move || shared.run());
        }
    }

    fn configure(&self, config_json: String) -> String {
        let set = || {
            let config = Config::parse(&config_json)?;
            let mut state = self.0.state();
            let dir = state.dir.clone().ok_or("the module has no directory yet")?;
            let saved = serde_json::to_vec_pretty(&config).map_err(|error| error.to_string())?;
            Files::open(&dir)?.save(CONFIG_FILE, &saved)?;
            let shown = json!(config);
            state.config = Some(config);
            self.0.wake.notify_all();
            Ok(shown)
        };
        answer(set())
    }

    fn get_config(&self) -> String {
        answer(Ok(json!(self.0.state().config)))
    }

    fn status(&self) -> String {
        let state = self.0.state();
        answer(Ok(json!({
            "configured": state.config.is_some(),
            "error": state.error,
            "node": state.node["status"],
            "events": state.node["events"],
        })))
    }

    fn register_warden(&self, bond: String) -> String {
        self.0.start_job("register", json::amount(&bond).map(Task::Register))
    }

    fn add_bond(&self, amount: String) -> String {
        self.0.start_job("add to the bond", json::amount(&amount).map(|amount| Task::Bond(Change::Add(amount))))
    }

    fn unbond(&self, amount: String) -> String {
        self.0.start_job("unbond", json::amount(&amount).map(|amount| Task::Bond(Change::TakeBack(amount))))
    }

    fn collect_bond(&self) -> String {
        self.0.start_job("collect the bond", Ok(Task::Bond(Change::Collect)))
    }

    fn register_extension(&self, extension_json: String) -> String {
        let extension = json::extension(&extension_json).map(Instruction::RegisterExtension);
        self.0.start_job("register an extension", extension.map(|instruction| Task::Instruct(instruction.into())))
    }

    fn request_secret(&self, request_json: String) -> String {
        let payer = self.0.state().config.as_ref().map(Config::account).unwrap_or_default();
        let request = json::request(&request_json, payer).map(Instruction::RequestSecret);
        self.0.start_job("request a secret", request.map(|instruction| Task::Instruct(instruction.into())))
    }

    fn job(&self, number: u64) -> String {
        let state = self.0.state();
        let job = state.jobs.get(&number).ok_or_else(|| format!("there is no job {number}, or no more"));
        answer(job.map(|job| match &job.result {
            None => json!({ "state": "waiting", "what": job.what }),
            Some(Ok(result)) => json!({ "state": "done", "what": job.what, "result": result }),
            Some(Err(error)) => json!({ "state": "failed", "what": job.what, "error": error }),
        }))
    }

    fn program(&self) -> String {
        self.0.read(|reader| reader.get::<Head>(&()), json::program)
    }

    fn secret(&self, id: String) -> String {
        self.0.read(|reader| reader.get::<Secret>(&bytes32(&id)?), json::secret)
    }

    fn cohort(&self, number: u64) -> String {
        self.0.read(|reader| reader.get::<Cohort>(&number), json::cohort)
    }
}

/// Called by the generated code when the module is loaded.
#[no_mangle]
pub extern "Rust" fn logos_module_install() {
    install::<Wardens>();
}
