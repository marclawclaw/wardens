//! Drives `lockbox`, the example application: it deploys it, and sends it what its owner, its referee and anyone send.
use anyhow::{anyhow, bail, ensure, Result};
use lee::{AccountId, Actor, PublicAccountEvidence};
use lee_core::program::PdaSeed;
use lockbox::{Boxes, Call, Command, STATE_SEED};
use wardens_core::message::{Instruction, Message, Outcome};
use wardens_core::program::{Action, Actions, Caller, Capacities, Request, Secret, State};
use wardens_core::store;
use wardens_threshold::SecretId;

use crate::client::Client;

/// Where the lockbox is, and who signs for it.
pub struct App {
    pub program: AccountId,
    pub state: Actor,
    pub owner: AccountId,
    pub referee: AccountId,
}

impl App {
    /// Deploys the lockbox, and sets it up for the `wardens` program of `client`.
    pub async fn deploy(client: &mut Client, bytecode: &[u8]) -> Result<Self> {
        let program = client.deploy("lockbox", bytecode).await?;
        let state = Actor::new(AccountId::for_public_pda(&program, &PdaSeed::new(STATE_SEED)), program);
        let [owner, referee] = client.accounts(2)?[..] else { unreachable!() };
        let setup = borsh::to_vec(&Command::Setup { wardens: *client.program.value(), referee: *referee.value() })?;
        let evidence = vec![PublicAccountEvidence::Pda { program, seed: PdaSeed::new(STATE_SEED) }];
        ensure!(client.through("set up the lockbox", state, setup, &[], None, &[], evidence).await?, "not set up");
        Ok(Self { program, state, owner, referee })
    }

    pub fn caller(&self) -> Caller {
        Caller::Program(*self.program.value())
    }

    pub async fn boxes(&self, client: &Client) -> Result<Boxes> {
        Ok(borsh::from_slice(&client.state_of(self.state).await?)?)
    }

    /// Opens box `number` for `recipient`, signed by `signers`. Returns its secret if the lockbox takes it.
    pub async fn open(
        &self,
        client: &mut Client,
        number: u32,
        recipient: [u8; 32],
        payer: AccountId,
        signers: &[AccountId],
    ) -> Result<Option<SecretId>> {
        let capacities = client.read::<Capacities>(&()).await?.digest();
        let (actions, context, payer) = (Actions::of(&Action::ALL), lockbox::context(number), *payer.value());
        // The lockbox is the requester, and raises the events: it names no other raiser.
        let request = Request { actions, raiser: None, recipient, value: 1_000, context, payer, capacities };
        let (outcome, message) = client.message_of(self.caller(), Instruction::RequestSecret(request)).await?;
        let Outcome::Id(secret) = outcome else { bail!("{outcome:?}") };
        let owner = *self.owner.value();
        let open = |call| Command::Open { owner, recipient, value: 1_000, payer, capacities, secret, call };
        Ok(self.send(client, "open a box", signers, &message, open).await?.then_some(secret))
    }

    /// Has the lockbox read box `number`'s secret from the program. Returns the key it learnt.
    pub async fn learn(&self, client: &mut Client, number: u32) -> Result<[u8; 32]> {
        let secret = self.boxes(client).await?.boxes[number as usize].secret;
        let reads = [store::key::<Secret>(&secret)];
        let learn = borsh::to_vec(&Command::Learn { number })?;
        ensure!(client.through("read a box's key", self.state, learn, &[], None, &reads, vec![]).await?, "not read");
        let State::Active { key, .. } = client.read::<Secret>(&secret).await?.state else { bail!("no key yet") };
        let learnt = self.boxes(client).await?.boxes[number as usize].key;
        ensure!(learnt == Some(key), "box {number} learnt {learnt:?}, not its key");
        Ok(key)
    }

    /// Says that box `number` is due, signed by `signer`. Whether the lockbox takes it.
    pub async fn due(&self, client: &mut Client, number: u32, signer: AccountId) -> Result<bool> {
        let due = borsh::to_vec(&Command::Due { number })?;
        client.through("say a box is due", self.state, due, &[signer], None, &[], vec![]).await
    }

    /// Has the lockbox raise an event, `raise`, with `command`, signed by `signers`. Its number if the lockbox takes it.
    pub async fn raise(
        &self,
        client: &mut Client,
        what: &str,
        signers: &[AccountId],
        raise: Instruction,
        command: impl FnOnce(Call) -> Command,
    ) -> Result<Option<u64>> {
        let (outcome, message) = client.message_of(self.caller(), raise).await?;
        let Outcome::Number(number) = outcome else { bail!("{outcome:?}") };
        Ok(self.send(client, what, signers, &message, command).await?.then_some(number))
    }

    async fn send(
        &self,
        client: &mut Client,
        what: &str,
        signers: &[AccountId],
        message: &Message,
        command: impl FnOnce(Call) -> Command,
    ) -> Result<bool> {
        let Message::Execute { now, claims, .. } = message else { return Err(anyhow!("not an instruction")) };
        let command = borsh::to_vec(&command(Call { now: *now, claims: claims.clone() }))?;
        client.through(what, self.state, command, signers, Some(message), &[], vec![]).await
    }
}
