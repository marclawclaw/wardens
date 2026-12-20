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
use wardens_core::message::{execute, root_key, seed, Claim, Instruction, Message, Outcome};
use wardens_core::program::{Caller, Error};
use wardens_core::store::{key, Key, Record, Store};

/// How far `now` is put behind this machine's clock, so that the next block's time is in the window.
pub const LAG: u64 = 5_000;
/// The most a transaction may use.
const GAS_LIMIT: u64 = 10_000_000;

pub fn now_ms() -> Result<u64> {
    Ok(u64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis())?)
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
    costs: BTreeMap<String, Cost>,
}

impl Client {
    pub async fn deploy(bytecode: &[u8], payer: AccountId) -> Result<Self> {
        let mut wallet = WalletCore::from_env()?;
        let binary = risc0_binfmt::ProgramBinary::decode(bytecode).map_err(|e| anyhow!("program binary: {e}"))?;
        let count = binary.user_elf.len().div_ceil(MAX_SEGMENT_DATA_LEN);
        let header = wallet.create_new_account_public(None).0;
        let segments: Vec<_> = (0..count).map(|_| wallet.create_new_account_public(None).0).collect();
        wallet.store_persistent_data()?;
        let loader = ProgramLoader(&wallet);
        let program = loader.deploy(header, &segments, bytecode.to_vec(), true, Some(payer)).await?;
        println!("deployed at {program} in {count} segments");
        Ok(Self { wallet, payer, program, new: BTreeSet::new(), started: false, costs: BTreeMap::new() })
    }

    pub fn accounts(&mut self, count: usize) -> Result<Vec<AccountId>> {
        let accounts: Vec<_> = (0..count).map(|_| self.wallet.create_new_account_public(None).0).collect();
        self.wallet.store_persistent_data()?;
        self.new.extend(&accounts);
        Ok(accounts)
    }

    fn record(&self, key: &Key) -> Actor {
        Actor::new(AccountId::for_public_pda(&self.program, &PdaSeed::new(seed(key))), self.program)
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
        let (caller, now) = (Caller::Account(*signer.value()), now_ms()? - LAG);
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

    async fn submit(&mut self, what: &str, signer: AccountId, message: &Message, to: Option<Actor>) -> Result<bool> {
        let root = self.record(&root_key());
        let to = to.unwrap_or(root);
        let mut actors = vec![(to, Authority::None), (Actor::new(signer, self.program), Authority::Signer)];
        let mut records = 0;
        if let Message::Execute { claims, .. } = message {
            records = claims.len();
            actors.extend(claims.iter().map(|(key, _)| (self.record(key), Authority::None)));
        }
        let mut evidence = Vec::new();
        if !self.started {
            // The root has no account yet, and nothing in the program to vouch for it.
            evidence.push(PublicAccountEvidence::Pda { program: self.program, seed: PdaSeed::new(seed(&root_key())) });
        }
        let mut accounts = vec![self.payer];
        accounts.extend(Some(signer).filter(|signer| *signer != self.payer));
        let nonces = self.wallet.get_accounts_nonces(&accounts).await?;
        let mut keys = Vec::new();
        for (account, nonce) in accounts.iter().zip(&nonces) {
            let secret = self.wallet.storage().key_chain().pub_account_secret(*account);
            let secret = secret.ok_or(anyhow!("{account}: no key"))?;
            if self.new.contains(account) {
                evidence.push(PublicAccountEvidence::Key(initial_key(secret)));
            }
            keys.push(Signer::new(secret, *nonce, KeyType::Schnorr, KeyType::Schnorr));
        }
        let fee = FeeDeclaration::new(self.payer, GAS_LIMIT, 0, max_fee_for(GAS_LIMIT));
        let nonces = accounts.iter().copied().zip(nonces).collect();
        let message = TxMessage::new(to, borsh::to_vec(message)?, actors, nonces, Some(fee), evidence);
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
                self.new.remove(&signer);
                let cost = self.costs.entry(what.into()).or_default();
                cost.cycles = cost.cycles.max(receipt.fee.gas_exec);
                cost.bytes = cost.bytes.max(receipt.fee.gas_stor);
                cost.records = cost.records.max(records);
            }
            return Ok(receipt.success);
        }
        bail!("{what}: not included")
    }

    pub fn report(&self) {
        println!("| Transaction | Cycles | Bytes | Records |\n| --- | ---: | ---: | ---: |");
        for (what, cost) in &self.costs {
            println!("| {what} | {} | {} | {} |", cost.cycles, cost.bytes, cost.records);
        }
    }
}
