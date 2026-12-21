//! The `wardens` program on LEZ: a root actor that runs the instructions of `wardens-core`, and an actor for each record.
//! See `wardens_core::message` for what they tell each other.
//!
//! A message that is refused panics: the transaction fails and changes nothing.
use lee_core::{
    account::{AccountId, Actor},
    program::{PdaSeed, ReceiveInput, Response, StateReply, SyncMessage},
};
use wardens_core::message::{root_key, run_list, run_record, run_root, seed, Effects, Instruction, Message};
use wardens_core::program::{Caller, MAX_CLOCK_SKEW};
use wardens_core::store::Key;
use wardens_core::tokens::{plan, Authority};

lee_core::actor_entrypoint!(handle_message);

fn record(program: AccountId, key: &Key) -> Actor {
    Actor::new(AccountId::for_public_pda(&program, &PdaSeed::new(seed(key))), program)
}

fn handle_message(input: &ReceiveInput, message: Message) -> Response {
    let program = input.receiver.program_account_id;
    let root = record(program, &root_key());
    match message {
        Message::Execute { caller, now, instruction, claims } => {
            assert_eq!(input.receiver, root, "wardens: instructions go to the root");
            check_caller(input, caller);
            if let Instruction::Initialize(config) = &instruction {
                assert_eq!(config.program, *program.value(), "wardens: another program's configuration");
            }
            let Effects { head, records, payments, asset } =
                run_root(&input.pre_state, caller, now, &instruction, claims)
                    .unwrap_or_else(|error| panic!("wardens: {error:?}"));
            let mut response = head.map_or_else(Response::keep_state, Response::set_state);
            for message in records {
                let key = message.record().expect("the root writes to records alone");
                let to = SyncMessage::new(record(program, key), &message);
                response = response.send(to.with_pda_seeds(vec![PdaSeed::new(seed(key))]));
            }
            let derive = |program: &[u8; 32], seed: &[u8; 32]| {
                *AccountId::for_public_pda(&AccountId::new(*program), &PdaSeed::new(*seed)).value()
            };
            for call in plan(program.value(), &asset, &payments, &derive).calls {
                let to = Actor::new(AccountId::new(call.to.account), AccountId::new(call.to.program));
                let (pda_seeds, grants) = match call.authority {
                    Authority::None => (vec![], vec![]),
                    Authority::Seed(seed) => (vec![PdaSeed::new(seed)], vec![]),
                    Authority::Signed => {
                        // A program that calls passes on the signature of whoever pays for the request.
                        assert!(input.grants.contains(&to), "wardens: whoever pays signs the payment");
                        (vec![], vec![to])
                    }
                };
                let (pda_seeds, grants) = (pda_seeds.into_iter().collect(), grants.into_iter().collect());
                response = response.send(SyncMessage { to, message: call.message, pda_seeds, grants });
            }
            response.try_timestamp_window(now..now.saturating_add(MAX_CLOCK_SKEW)).expect("wardens: time window")
        }
        Message::Apply { key, expect, write } => {
            check_root(input, &key);
            let write = run_record(&input.pre_state, expect, write);
            let write = write.unwrap_or_else(|| panic!("wardens: record {key:02x?} does not hold what was claimed"));
            write.map_or_else(Response::keep_state, Response::set_state)
        }
        Message::Read => {
            let reader = input.from.expect("wardens: a read is sent by a program, to answer");
            // As LEZ's native token does: the reply gives back the grant that the reader lent.
            Response::keep_state().send(SyncMessage::new(reader, &StateReply::from(input)).with_lent_grant(input))
        }
        Message::List(change) => {
            check_root(input, &change.key);
            let write = run_list(&input.pre_state, &change);
            let write = write.unwrap_or_else(|| panic!("wardens: list {:02x?} takes no more", change.key));
            write.map_or_else(Response::keep_state, Response::set_state)
        }
    }
}

/// That this is the actor of the record `key`, and the root sent the message.
fn check_root(input: &ReceiveInput, key: &Key) {
    let program = input.receiver.program_account_id;
    assert_eq!(input.from, Some(record(program, &root_key())), "wardens: records answer to the root alone");
    assert!(input.is_authorized(), "wardens: the root names the record's seed");
    assert_eq!(input.receiver, record(program, key), "wardens: another record");
}

fn check_caller(input: &ReceiveInput, caller: Caller) {
    let program = input.receiver.program_account_id;
    match caller {
        Caller::Account(account) => {
            let signer = Actor::new(AccountId::new(account), program);
            assert!(input.grants.contains(&signer), "wardens: the caller signs with its actor under this program");
        }
        Caller::Program(id) => {
            let sender = input.from.expect("wardens: not sent by a program").program_account_id;
            assert!(sender != program && *sender.value() == id, "wardens: sent by another program");
        }
    }
}
