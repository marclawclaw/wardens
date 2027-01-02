//! `auction`: an example application that keeps its keys with Wardens, and is not part of Wardens. Its rules are in the
//! `auction` crate; this runs them on LEZ.
//!
//! A message that is refused panics: the transaction fails and changes nothing.
use auction::{Auctions, Command, Then};
use lee_core::{
    account::{AccountId, Actor},
    program::{PdaSeed, ReceiveInput, Response, StateReply, SyncMessage},
};
use wardens_core::message::{root_key, seed, Message};
use wardens_core::program::{Caller, Secret};
use wardens_core::store::{key, Key};

lee_core::actor_entrypoint!(raw handle_message);

fn handle_message(input: &ReceiveInput) -> Response {
    let program = input.receiver.program_account_id;
    if input.pre_state.is_empty() {
        let Command::Setup { wardens } = command(input) else { panic!("auction: not set up") };
        return keep(&Auctions::new(wardens));
    }
    let mut auctions: Auctions = borsh::from_slice(&input.pre_state).expect("auctions");
    let wardens = AccountId::new(auctions.wardens);
    if input.from.is_some_and(|from| from.program_account_id == wardens) {
        let reply: StateReply = borsh::from_slice(&input.message).expect("auction: a reply from Wardens");
        let secret: Secret = borsh::from_slice(&reply.state).expect("auction: the auction's secret is on Wardens");
        auctions.learn(*program.value(), &secret).unwrap_or_else(refuse);
        return keep(&auctions);
    }
    let signed = |account: &[u8; 32]| input.grants.contains(&Actor::new(AccountId::new(*account), program));
    let then = auctions.run(command(input), signed).unwrap_or_else(refuse);
    let response = keep(&auctions);
    let record = |key: &Key| Actor::new(AccountId::for_public_pda(&wardens, &PdaSeed::new(seed(key))), wardens);
    let within =
        |response: Response, from, until| response.try_timestamp_window(from..until).expect("auction: a time window");
    match then {
        Then::Nothing => response,
        Then::Within { from, until } => within(response, from, until),
        Then::Read { secret, from, until } => {
            within(response.send(SyncMessage::new(record(&key::<Secret>(&secret)), &Message::Read)), from, until)
        }
        Then::Tell { instruction, call } => {
            let caller = Caller::Program(*program.value());
            let message = Message::Execute { caller, now: call.now, instruction, claims: call.claims };
            // Whoever pays signed for it, and the program passes that on: nothing that is signed for the auction.
            let lent = input.grants.iter().copied().filter(|grant| grant.program_account_id != program);
            response.send(SyncMessage::new(record(&root_key()), &message).with_grants(lent))
        }
    }
}

fn command(input: &ReceiveInput) -> Command {
    assert!(input.from.is_none(), "auction: commands come from transactions");
    borsh::from_slice(&input.message).expect("auction: a command")
}

fn refuse<T>(refusal: &str) -> T {
    panic!("auction: {refusal}")
}

fn keep(auctions: &Auctions) -> Response {
    Response::set_state(borsh::to_vec(auctions).expect("auctions"))
}
