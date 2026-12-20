//! The `wardens` program on LEZ: a root actor that runs the instructions of `wardens-core`, and an actor for each record.
//! See `wardens_core::message` for what they tell each other.
//!
//! A message that is refused panics: the transaction fails and changes nothing.
use lee_core::{
    account::{AccountId, Actor},
    program::{PdaSeed, ReceiveInput, Response, SyncMessage},
};
use wardens_core::message::{root_key, run_record, run_root, seed, Instruction, Message, MAX_CLOCK_SKEW};
use wardens_core::program::Caller;
use wardens_core::store::Key;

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
            let (head, applies) = run_root(&input.pre_state, caller, now, &instruction, claims)
                .unwrap_or_else(|error| panic!("wardens: {error:?}"));
            let mut response = head.map_or_else(Response::keep_state, Response::set_state);
            for message in applies {
                let Message::Apply { key, .. } = &message else { unreachable!() };
                let to = SyncMessage::new(record(program, key), &message);
                response = response.send(to.with_pda_seeds(vec![PdaSeed::new(seed(key))]));
            }
            response.try_timestamp_window(now..now.saturating_add(MAX_CLOCK_SKEW)).expect("wardens: time window")
        }
        Message::Apply { key, expect, write } => {
            assert_eq!(input.from, Some(root), "wardens: records answer to the root alone");
            assert!(input.is_authorized(), "wardens: the root names the record's seed");
            assert_eq!(input.receiver, record(program, &key), "wardens: another record");
            let write = run_record(&input.pre_state, expect, write);
            let write = write.unwrap_or_else(|| panic!("wardens: record {key:02x?} does not hold what was claimed"));
            write.map_or_else(Response::keep_state, Response::set_state)
        }
    }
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
