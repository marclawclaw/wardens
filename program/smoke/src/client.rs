//! Sends the program's messages, each dry-run first on records fetched from the sequencer.
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context as _, Result};
use borsh::BorshDeserialize;
use common::transaction::LeeTransaction;
use lee::{
    public_transaction::{Message as TxMessage, WitnessSet},
    signature::{initial_key, Signer},
    AccountId, Actor, Authority, FeeDeclaration, PublicAccountEvidence, PublicTransaction,
};
use lee_core::{program::PdaSeed, signing_key::KeyType};
use program_loader_core::MAX_SEGMENT_DATA_LEN;
use sequencer_service_rpc::RpcClient as _;
use wallet::{max_fee_for, program_facades::program_loader::ProgramLoader, WalletCore};
use wardens_core::message::{execute, root_key, run_root, seed, Claim, Instruction, Message, Outcome};
use wardens_core::program::{Caller, Error};
use wardens_core::store::{key, Key, Payment, Record, Store};
use wardens_core::tokens::{self, plan, Asset, Plan};

/// How far `now` is put behind this machine's clock, so that the next block's time is in the window.
pub const LAG: u64 = 5_000;
/// The most a transaction may use.
const GAS_LIMIT: u64 = 10_000_000;

pub fn now_ms() -> Result<u64> {
    Ok(u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis())?)
}

fn derive(program: &[u8; 32], seed: &[u8; 32]) -> [u8; 32] {
    *AccountId::for_public_pda(&AccountId::new(*program), &PdaSeed::new(*seed)).value()
}

/// The largest transaction of a kind.
#[derive(Default)]
struct Cost {
    cycles: u64,
    bytes: u64,
    records: usize,
}

pub struct Client {
    wallet: WalletCore<sequencer_service_rpc::SequencerClient>,
    payer: AccountId,
    pub program: AccountId,
    /// Accounts whose key LEZ does not know yet.
    new: BTreeSet<AccountId>,
    started: bool,
    /// The holding that new tokens come from.
    mint: Option<AccountId>,
    costs: BTreeMap<String, Cost>,
}

impl Client {
    pub async fn new(payer: AccountId) -> Result<Self> {
        let wallet = WalletCore::from_env()?;
        let program = AccountId::new([0; 32]);
        Ok(Self { wallet, payer, program, new: BTreeSet::new(), started: false, mint: None, costs: BTreeMap::new() })
    }

    pub async fn deploy(&mut self, name: &str, bytecode: &[u8]) -> Result<AccountId> {
        let binary = risc0_binfmt::ProgramBinary::decode(bytecode).map_err(|e| anyhow!("program binary: {e}"))?;
        let count = binary.user_elf.len().div_ceil(MAX_SEGMENT_DATA_LEN);
        let header = self.wallet.create_new_account_public(None).0;
        let segments: Vec<_> = (0..count).map(|_| self.wallet.create_new_account_public(None).0).collect();
        self.wallet.store_persistent_data()?;
        let loader = ProgramLoader(&self.wallet);
        let program = loader.deploy(header, &segments, bytecode.to_vec(), true, Some(self.payer)).await?;
        println!("{name} deployed at {program} in {count} segments");
        Ok(program)
    }

    pub fn accounts(&mut self, count: usize) -> Result<Vec<AccountId>> {
        let accounts: Vec<_> = (0..count).map(|_| self.wallet.create_new_account_public(None).0).collect();
        self.wallet.store_persistent_data()?;
        self.new.extend(&accounts);
        Ok(accounts)
    }

    /// Takes on accounts whose keys the wallet has and LEZ does not know yet.
    #[allow(dead_code)] // Only `wardens-devnet` does.
    pub fn adopt(&mut self, accounts: &[AccountId]) {
        self.new.extend(accounts);
    }

    fn record(&self, key: &Key) -> Actor {
        Actor::new(AccountId::for_public_pda(&self.program, &PdaSeed::new(seed(key))), self.program)
    }

    /// What `actor` holds, for its program.
    #[allow(dead_code)] // Only the smoke test does.
    pub async fn state_of(&self, actor: Actor) -> Result<Vec<u8>> {
        let view = self.wallet.client_owned().get_account_view(actor).await.map_err(|e| anyhow!("{e}"))?;
        Ok(view.map(|account| account.data.actor_state(actor.program_account_id).to_vec()).unwrap_or_default())
    }

    /// The actor of the record `key`.
    #[allow(dead_code)] // Only the smoke test does.
    pub fn record_of(&self, key: &Key) -> Actor {
        self.record(key)
    }

    pub async fn fetch(&self, key: &Key) -> Result<Option<Vec<u8>>> {
        let view = self.wallet.client_owned().get_account_view(self.record(key)).await.map_err(|e| anyhow!("{e}"))?;
        let held = view.map(|account| account.data.actor_state(self.program).to_vec());
        Ok(held.filter(|held| !held.is_empty()))
    }

    pub async fn read<R: Record + BorshDeserialize>(&self, id: &R::Id) -> Result<R> {
        let held = self.fetch(&key::<R>(id)).await?.context("no such record")?;
        Ok(borsh::from_slice(&held)?)
    }

    pub async fn find<R: Record + BorshDeserialize>(&self, id: &R::Id) -> Result<Option<R>> {
        let held = self.fetch(&key::<R>(id)).await?;
        Ok(held.map(|held| borsh::from_slice(&held)).transpose()?)
    }

    /// Runs an instruction here. Returns its outcome and the claims it needs.
    async fn run(
        &self,
        caller: Caller,
        now: u64,
        instruction: &Instruction,
    ) -> Result<Result<(Outcome, Vec<Claim>), Error>> {
        let mut records: BTreeMap<Key, Option<Vec<u8>>> = BTreeMap::new();
        records.insert(root_key(), self.fetch(&root_key()).await?);
        loop {
            let mut store = Store::new(records.clone());
            match execute(&mut store, caller, now, instruction) {
                Err(Error::NotLoaded(key)) => {
                    let held = self.fetch(&key).await?;
                    records.insert(key, held);
                }
                Err(error) => return Ok(Err(error)),
                Ok(outcome) => {
                    records.remove(&root_key());
                    return Ok(Ok((outcome, records.into_iter().collect())));
                }
            }
        }
    }

    pub async fn dry_run(&self, caller: Caller, instruction: &Instruction) -> Result<Outcome, Error> {
        let now = now_ms().expect("a clock") - LAG;
        self.run(caller, now, instruction).await.expect("the sequencer answers").map(|(outcome, _)| outcome)
    }

    async fn message(&self, signer: AccountId, instruction: Instruction) -> Result<(Outcome, Message)> {
        self.message_of(Caller::Account(*signer.value()), instruction).await
    }

    /// The message that runs `instruction` for `caller`, and its outcome now.
    pub async fn message_of(&self, caller: Caller, instruction: Instruction) -> Result<(Outcome, Message)> {
        let now = now_ms()? - LAG;
        let run = self.run(caller, now, &instruction).await?;
        let (outcome, claims) = run.map_err(|error| anyhow!("refused in the dry run: {error:?}"))?;
        Ok((outcome, Message::Execute { caller, now, instruction, claims }))
    }

    /// Sends an instruction that must succeed.
    pub async fn send(&mut self, what: &str, signer: AccountId, instruction: Instruction) -> Result<Outcome> {
        let (outcome, message) = self.message(signer, instruction).await.with_context(|| what.to_string())?;
        ensure!(self.submit(what, signer, &message, None).await?, "{what}: reverted");
        self.started = true;
        Ok(outcome)
    }

    fn check_refused(&self, what: &str, success: bool) -> Result<()> {
        ensure!(!success, "the program took {what}");
        println!("refused, as it must be: {what}");
        Ok(())
    }

    /// Sends an instruction that only the program on LEZ refuses.
    pub async fn refused(&mut self, what: &str, signer: AccountId, instruction: Instruction) -> Result<()> {
        let (_, message) = self.message(signer, instruction).await?;
        let success = self.submit(what, signer, &message, None).await?;
        self.check_refused(what, success)
    }

    /// Sends an instruction in the name of `caller` with only `signer`'s signature.
    pub async fn unsigned(
        &mut self,
        what: &str,
        signer: AccountId,
        caller: AccountId,
        instruction: Instruction,
    ) -> Result<()> {
        let (_, message) = self.message(caller, instruction).await?;
        let success = self.submit(what, signer, &message, None).await?;
        self.check_refused(what, success)
    }

    /// Sends an instruction with an altered copy of the record `key`.
    pub async fn forged(&mut self, what: &str, signer: AccountId, instruction: Instruction, key: &Key) -> Result<()> {
        let (_, mut message) = self.message(signer, instruction).await?;
        let Message::Execute { claims, .. } = &mut message else { unreachable!() };
        let claim = claims.iter_mut().find(|(claimed, _)| claimed == key).context("the record is not used")?;
        // The run's secrets: their number, then the first one's id.
        claim.1.as_mut().context("no such record")?[4] ^= 1;
        let success = self.submit(what, signer, &message, None).await?;
        self.check_refused(what, success)
    }

    /// Sends a message straight to a record.
    pub async fn direct(&mut self, what: &str, signer: AccountId, key: &Key, message: Message) -> Result<()> {
        let success = self.submit(what, signer, &message, Some(self.record(key))).await?;
        self.check_refused(what, success)
    }

    /// The records an instruction reaches, and its calls to the token programs.
    async fn reached(&self, message: &Message) -> Result<(Vec<Key>, Plan)> {
        let Message::Execute { caller, now, instruction, claims } = message else { return Ok(Default::default()) };
        let held = self.fetch(&root_key()).await?.unwrap_or_default();
        // A message that is to be refused pays nothing.
        Ok(match run_root(&held, *caller, *now, instruction, claims.clone()) {
            Ok(effects) => (
                effects.records.iter().filter_map(Message::record).cloned().collect(),
                plan(self.program.value(), &effects.asset, &effects.payments, &derive),
            ),
            Err(_) => (claims.iter().map(|(key, _)| key.clone()).collect(), Plan::default()),
        })
    }

    /// The actors that a message to the root reaches, and how many records.
    async fn reaches(&self, message: &Message) -> Result<(Vec<(Actor, Authority)>, usize)> {
        let mut actors = vec![(self.record(&root_key()), Authority::None)];
        let (records, plan) = self.reached(message).await?;
        actors.extend(records.iter().map(|key| (self.record(key), Authority::None)));
        let outside = |actor: &tokens::Actor| Actor::new(AccountId::new(actor.account), AccountId::new(actor.program));
        for call in &plan.calls {
            let signed = call.authority == tokens::Authority::Signed;
            actors.push((outside(&call.to), if signed { Authority::Signer } else { Authority::None }));
        }
        actors.extend(plan.reached.iter().map(|actor| (outside(actor), Authority::None)));
        Ok((actors, records.len()))
    }

    async fn submit(&mut self, what: &str, signer: AccountId, message: &Message, to: Option<Actor>) -> Result<bool> {
        let to = to.unwrap_or(self.record(&root_key()));
        let mut actors = vec![(to, Authority::None), (Actor::new(signer, self.program), Authority::Signer)];
        let (reached, records) = self.reaches(message).await?;
        actors.extend(reached);
        let mut evidence = Vec::new();
        if !self.started {
            // The root has no account yet, and nothing in the program to vouch for it.
            evidence.push(PublicAccountEvidence::Pda { program: self.program, seed: PdaSeed::new(seed(&root_key())) });
        }
        let receipt = self.transact(what, to, borsh::to_vec(message)?, actors, &[signer], evidence).await?;
        self.count(what, receipt, records);
        Ok(receipt.is_some())
    }

    /// Sends `command` to `entry`, an actor of another program, signed by `signers` there. That program goes on to
    /// send `message` to the root, if there is one, and to read the records `reads`.
    #[allow(dead_code)] // Only the smoke test does.
    #[allow(clippy::too_many_arguments)]
    pub async fn through(
        &mut self,
        what: &str,
        entry: Actor,
        command: Vec<u8>,
        signers: &[AccountId],
        message: Option<&Message>,
        reads: &[Key],
        evidence: Vec<PublicAccountEvidence>,
    ) -> Result<bool> {
        let program = entry.program_account_id;
        let mut actors = vec![(entry, Authority::None)];
        actors.extend(signers.iter().map(|signer| (Actor::new(*signer, program), Authority::Signer)));
        let mut records = reads.len();
        if let Some(message) = message {
            let (reached, count) = self.reaches(message).await?;
            actors.extend(reached);
            records += count;
        }
        actors.extend(reads.iter().map(|key| (self.record(key), Authority::None)));
        let receipt = self.transact(what, entry, command, actors, signers, evidence).await?;
        self.count(what, receipt, records);
        Ok(receipt.is_some())
    }

    fn count(&mut self, what: &str, receipt: Option<(u64, u64)>, records: usize) {
        if let Some((cycles, bytes)) = receipt {
            let cost = self.costs.entry(what.into()).or_default();
            cost.cycles = cost.cycles.max(cycles);
            cost.bytes = cost.bytes.max(bytes);
            cost.records = cost.records.max(records);
        }
    }

    /// Sends a transaction. Returns its cycles and bytes if it succeeds.
    async fn transact(
        &mut self,
        what: &str,
        to: Actor,
        message: Vec<u8>,
        declared: Vec<(Actor, Authority)>,
        signers: &[AccountId],
        mut evidence: Vec<PublicAccountEvidence>,
    ) -> Result<Option<(u64, u64)>> {
        // Each actor once, as a signer if it is one anywhere.
        let mut actors: Vec<(Actor, Authority)> = Vec::new();
        for (actor, authority) in declared {
            match actors.iter_mut().find(|(known, _)| *known == actor) {
                Some((_, known)) if matches!(authority, Authority::Signer) => *known = authority,
                Some(_) => {}
                None => actors.push((actor, authority)),
            }
        }
        let mut accounts = vec![self.payer];
        accounts.extend(signers.iter().filter(|signer| **signer != self.payer));
        let nonces = self.wallet.get_accounts_nonces(&accounts).await?;
        let mut keys = Vec::new();
        for (account, nonce) in accounts.iter().zip(&nonces) {
            let secret = self.wallet.storage().key_chain().pub_account_secret(*account);
            let secret = secret.ok_or(anyhow!("{account}: no key"))?;
            keys.push(Signer::new(secret, *nonce, KeyType::Schnorr, KeyType::Schnorr));
        }
        // LEZ takes a transaction that touches an account it does not know only with the account's key, signed or not.
        let touched = actors.iter().map(|(actor, _)| actor.account_id).chain(accounts.iter().copied());
        let introduced: BTreeSet<_> = touched.filter(|account| self.new.contains(account)).collect();
        for account in &introduced {
            let secret = self.wallet.storage().key_chain().pub_account_secret(*account);
            evidence.push(PublicAccountEvidence::Key(initial_key(secret.ok_or(anyhow!("{account}: no key"))?)));
        }
        let fee = FeeDeclaration::new(self.payer, GAS_LIMIT, 0, max_fee_for(GAS_LIMIT));
        let nonces = accounts.iter().copied().zip(nonces).collect();
        let message = TxMessage::new(to, message, actors, nonces, Some(fee), evidence);
        let witness = WitnessSet::sign(&message, &self.wallet.zone().await?, &keys);
        let transaction = LeeTransaction::Public(PublicTransaction::new(message, witness));
        let client = self.wallet.client_owned();
        let hash = client.send_transaction(transaction).await.map_err(|e| anyhow!("{what}: {e}"))?;
        for _ in 0..600 {
            let receipt = client.get_transaction_receipt(hash).await.map_err(|e| anyhow!("{e}"))?;
            let Some(receipt) = receipt else {
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            };
            if receipt.success {
                self.new.retain(|account| !introduced.contains(account));
            }
            return Ok(receipt.success.then_some((receipt.fee.gas_exec, receipt.fee.gas_stor)));
        }
        bail!("{what}: not included")
    }

    /// Deploys the token programs, and gives the payer `supply` of a new token.
    pub async fn token(&mut self, token: &[u8], holdings: &[u8], supply: u128) -> Result<Asset> {
        let program = self.deploy("token program", token).await?;
        let holdings = self.deploy("holdings program", holdings).await?;
        let [definition, first] = self.accounts(2)?[..] else { unreachable!() };
        let new = token_core::Message::NewDefinition {
            name: "bond".into(),
            total_supply: supply,
            mint_authority: None,
            holding: first,
        };
        let at = |account| Actor::new(account, program);
        let actors = vec![(at(definition), Authority::Signer), (at(first), Authority::Signer)];
        let signers = [definition, first];
        let done = self.transact("new token", at(definition), borsh::to_vec(&new)?, actors, &signers, vec![]).await?;
        ensure!(done.is_some(), "new token: reverted");

        let asset =
            Asset::Token { program: *program.value(), holdings: *holdings.value(), definition: *definition.value() };
        self.mint = Some(first);
        Ok(asset)
    }

    /// Gives an account some of the bond asset.
    pub async fn fund(&mut self, asset: &Asset, to: AccountId, amount: u128) -> Result<()> {
        // The calls of a payment from the escrow, with whoever has the funds in its place.
        let plan = plan(self.program.value(), asset, &[Payment::Out { to: *to.value(), amount }], &derive);
        let escrow = tokens::escrow(self.program.value(), &derive);
        let from = self.mint.unwrap_or(self.payer);
        let outside = |actor: &tokens::Actor| Actor::new(AccountId::new(actor.account), AccountId::new(actor.program));
        let reached: Vec<_> = plan.reached.iter().map(|actor| (outside(actor), Authority::None)).collect();
        for call in &plan.calls {
            let paying = call.to.account == escrow;
            let to = if paying { Actor::new(from, AccountId::new(call.to.program)) } else { outside(&call.to) };
            let mut actors = vec![(to, if paying { Authority::Signer } else { Authority::None })];
            actors.extend(reached.iter().cloned());
            let signers = if paying { vec![from] } else { vec![] };
            let done = self.transact("fund", to, call.message.clone(), actors, &signers, vec![]).await?;
            ensure!(done.is_some(), "fund: reverted");
        }
        Ok(())
    }

    /// What the program holds of bonds.
    pub async fn escrowed(&self, asset: &Asset) -> Result<u128> {
        let escrow = AccountId::new(tokens::escrow(self.program.value(), &derive));
        let client = self.wallet.client_owned();
        let actor = match asset {
            Asset::Native => Actor::native_balance(escrow),
            Asset::Token { program, .. } => Actor::new(escrow, AccountId::new(*program)),
        };
        let Some(view) = client.get_account_view(actor).await.map_err(|e| anyhow!("{e}"))? else { return Ok(0) };
        match asset {
            Asset::Native => view.data.native_balance().map_err(|e| anyhow!("{e}")),
            Asset::Token { program, .. } => {
                match token_core::TokenState::decode(view.data.actor_state(AccountId::new(*program))) {
                    Some(token_core::TokenState::Holding(holding)) => Ok(holding.balance),
                    _ => bail!("the escrow is no holding"),
                }
            }
        }
    }

    pub fn report(&self) {
        println!("| Transaction | Cycles | Bytes | Records |\n| --- | ---: | ---: | ---: |");
        for (what, cost) in &self.costs {
            println!("| {what} | {} | {} | {} |", cost.cycles, cost.bytes, cost.records);
        }
    }
}
